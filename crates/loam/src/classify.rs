use std::collections::{BTreeMap, BTreeSet};

use loam_core::seed::SeedManifest;
use serde::{Deserialize, Serialize};

use crate::diag::redact_secrets_in_text;
use crate::ir::{RestartPolicy, StateContractSpec, UnitExec, UnitSpec};
use crate::render::RenderedConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransitionClass {
    NoDeploy,
    Live,
    TrialBoot,
    Rejected,
    MigrationRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildReason {
    pub product: String,
    pub field: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateContractViolation {
    pub path: String,
    pub rule: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanReport {
    pub host: String,
    pub target: String,
    pub classification: TransitionClass,
    pub reused_products: Vec<String>,
    pub rebuilt_products: Vec<String>,
    pub restart_units: Vec<String>,
    pub deferred_next_start_units: Vec<String>,
    pub reasons: Vec<BuildReason>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub state_violations: Vec<StateContractViolation>,
    pub config_tree_sha256: String,
    pub config_erofs_verity_digest: String,
    pub boot_critical_digest: String,
    pub state_digest: String,
    pub runners: usize,
}

/// Optional already-built product digests supplied by `loam build` when
/// classifying against a previously signed `seed.json`.
#[derive(Debug, Clone)]
pub struct BuiltProductDigests {
    pub base_erofs_verity_digest: String,
    pub base_abi_id: String,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    pub apps_erofs_verity_digest: String,
    pub apps_requires_base: String,
    pub config_erofs_verity_digest: String,
}

/// Enforces `CANON.md` §7 (`I7`) state-contract forward & rollback safety across
/// `previous`, any observed `existing_schemas` on disk, and every retained
/// automatic fallback:
/// - Forward safety: `existing_schema ∈ candidate.reads` (when the observed
///   schema is unknown, conservatively covers `previous.reads ∪ previous.may_write`).
/// - Rollback safety: `candidate.may_write ⊆ previous.reads` (and every fallback's `reads`).
/// - Ownership / UID / GID stability & non-removal.
pub fn check_state_contract_transition(
    previous: &BTreeMap<String, StateContractSpec>,
    candidate: &BTreeMap<String, StateContractSpec>,
    existing_schemas: &BTreeMap<String, u32>,
    retained_fallbacks: &[&BTreeMap<String, StateContractSpec>],
) -> Vec<StateContractViolation> {
    let mut violations = Vec::new();
    for (path, prev) in previous {
        let Some(cand) = candidate.get(path) else {
            violations.push(StateContractViolation {
                path: path.clone(),
                rule: "contract_removed".into(),
                detail: format!(
                    "persistent state contract '{path}' removed in candidate; explicit migration required"
                ),
            });
            continue;
        };
        check_single_state_contract(
            path,
            prev,
            cand,
            existing_schemas.get(path).copied(),
            &mut violations,
        );
    }

    // Also enforce forward safety for any existing on-disk schema path not in `previous` (S6).
    for (path, &existing) in existing_schemas {
        if previous.contains_key(path) {
            continue;
        }
        match candidate.get(path) {
            None => violations.push(StateContractViolation {
                path: path.clone(),
                rule: "contract_removed".into(),
                detail: format!(
                    "existing persisted data v{existing} at '{path}' has no state contract in candidate"
                ),
            }),
            Some(cand) if !cand.reads.contains(&existing) => {
                violations.push(StateContractViolation {
                    path: path.clone(),
                    rule: "forward_safety".into(),
                    detail: format!(
                        "existing schema v{existing} at '{path}' is not in candidate.reads {:?}",
                        cand.reads
                    ),
                });
            }
            Some(_) => {}
        }
    }

    // Enforce rollback & ownership safety against ALL retained fallbacks for EVERY
    // candidate path, including paths absent from `previous` and reintroduced in
    // `candidate` (R2-2, R3-2).
    for (path, cand) in candidate {
        for (fb_idx, fb_map) in retained_fallbacks.iter().enumerate() {
            if let Some(fb) = fb_map.get(path) {
                if cand.owner_user != fb.owner_user || cand.uid != fb.uid || cand.gid != fb.gid {
                    violations.push(StateContractViolation {
                        path: path.clone(),
                        rule: "ownership_drift".into(),
                        detail: format!(
                            "state contract '{path}' changed ownership relative to fallback[{fb_idx}] from {} ({}:{}) to {} ({}:{})",
                            fb.owner_user, fb.uid, fb.gid, cand.owner_user, cand.uid, cand.gid
                        ),
                    });
                }
                if !cand.may_write.is_subset(&fb.reads) {
                    violations.push(StateContractViolation {
                        path: path.clone(),
                        rule: "rollback_safety".into(),
                        detail: format!(
                            "candidate.may_write {:?} at '{path}' is not a subset of fallback[{fb_idx}].reads {:?}",
                            cand.may_write, fb.reads
                        ),
                    });
                }
            }
        }
    }

    violations
}

fn check_single_state_contract(
    path: &str,
    prev: &StateContractSpec,
    cand: &StateContractSpec,
    existing_schema: Option<u32>,
    violations: &mut Vec<StateContractViolation>,
) {
    if cand.owner_user != prev.owner_user || cand.uid != prev.uid || cand.gid != prev.gid {
        violations.push(StateContractViolation {
            path: path.into(),
            rule: "ownership_drift".into(),
            detail: format!(
                "state contract '{path}' changed ownership from {} ({}:{}) to {} ({}:{})",
                prev.owner_user, prev.uid, prev.gid, cand.owner_user, cand.uid, cand.gid
            ),
        });
    }

    // Forward safety: if exact on-disk schema is known, check existing ∈ cand.reads;
    // otherwise conservatively cover every schema `prev` could read or write (S6).
    if let Some(existing) = existing_schema {
        if !cand.reads.contains(&existing) {
            violations.push(StateContractViolation {
                path: path.into(),
                rule: "forward_safety".into(),
                detail: format!(
                    "existing schema v{existing} at '{path}' is not in candidate.reads {:?}",
                    cand.reads
                ),
            });
        }
    } else {
        let possible_existing: BTreeSet<u32> = prev.reads.union(&prev.may_write).copied().collect();
        for v in possible_existing {
            if !cand.reads.contains(&v) {
                violations.push(StateContractViolation {
                    path: path.into(),
                    rule: "forward_safety".into(),
                    detail: format!(
                        "possible existing schema v{v} (from previous reads/may_write) at '{path}' is not in candidate.reads {:?}",
                        cand.reads
                    ),
                });
            }
        }
    }

    // Rollback safety: candidate.may_write ⊆ previous.reads.
    if !cand.may_write.is_subset(&prev.reads) {
        violations.push(StateContractViolation {
            path: path.into(),
            rule: "rollback_safety".into(),
            detail: format!(
                "candidate.may_write {:?} at '{path}' is not a subset of previous.reads {:?}",
                cand.may_write, prev.reads
            ),
        });
    }
}

/// Initial deployment plan when no previous deployment is supplied.
pub fn plan_initial(cand: &RenderedConfig) -> PlanReport {
    let restart_units = cand
        .units
        .values()
        .filter(|u| u.restart_policy == RestartPolicy::RestartOnChange)
        .map(|u| u.name.clone())
        .collect();
    PlanReport {
        host: cand.host_name.clone(),
        target: cand.target.clone(),
        classification: TransitionClass::TrialBoot,
        reused_products: Vec::new(),
        rebuilt_products: vec!["base".into(), "apps".into(), "config".into()],
        restart_units,
        deferred_next_start_units: Vec::new(),
        reasons: vec![BuildReason {
            product: "base".into(),
            field: "initial".into(),
            detail: "no prior deployment specified; full trial boot required".into(),
        }],
        state_violations: Vec::new(),
        config_tree_sha256: cand.config_tree_sha256.clone(),
        config_erofs_verity_digest: cand.config_erofs_verity_digest.clone(),
        boot_critical_digest: cand.boot_critical_digest.clone(),
        state_digest: cand.state_digest.clone(),
        runners: cand.boot_blockers.len(),
    }
}

/// Compares two compiled & rendered host configs (with optional explicit
/// changed-app set and ABI bindings) to produce an exact classification,
/// product reuse list, structured field-level reasons, and consumer restart plan.
#[allow(clippy::too_many_arguments)]
pub fn plan_between_configs(
    prev: &RenderedConfig,
    cand: &RenderedConfig,
    explicit_changed_apps: &BTreeSet<String>,
    prev_base_abi: Option<&str>,
    cand_base_abi: Option<&str>,
    cand_apps_requires_base: Option<&str>,
    existing_schemas: &BTreeMap<String, u32>,
    retained_fallbacks: &[&BTreeMap<String, StateContractSpec>],
) -> PlanReport {
    if prev.host_name != cand.host_name || prev.target != cand.target {
        return rejected_plan(
            cand,
            vec![BuildReason {
                product: "host".into(),
                field: "host.identity".into(),
                detail: format!(
                    "host/target binding changed from {}/{} to {}/{}",
                    prev.host_name, prev.target, cand.host_name, cand.target
                ),
            }],
        );
    }

    let base_changed = prev.base_inputs_digest != cand.base_inputs_digest
        || (prev_base_abi.is_some() && cand_base_abi.is_some() && prev_base_abi != cand_base_abi);
    let effective_base_abi = if base_changed {
        cand_base_abi
    } else {
        prev_base_abi.or(cand_base_abi)
    };
    if let (Some(req_abi), Some(base_abi)) = (cand_apps_requires_base, effective_base_abi)
        && req_abi != base_abi
    {
        return rejected_plan(
            cand,
            vec![BuildReason {
                product: "apps".into(),
                field: "apps.requires_base".into(),
                detail: format!(
                    "apps.requires_base '{req_abi}' is incompatible with target base.abi_id '{base_abi}' (I12)"
                ),
            }],
        );
    }

    let state_violations = check_state_contract_transition(
        &prev.state_contracts,
        &cand.state_contracts,
        existing_schemas,
        retained_fallbacks,
    );
    if !state_violations.is_empty() {
        return migration_plan(cand, state_violations);
    }

    // Derive changed apps from compared app inputs + explicit source changes;
    // any base/ABI change also invalidates apps (I12, S8).
    let mut effective_changed_apps = derive_changed_apps(prev, cand, explicit_changed_apps);
    if base_changed {
        effective_changed_apps.extend(cand.apps.keys().cloned());
    }
    let apps_changed = base_changed
        || prev.apps_inputs_digest != cand.apps_inputs_digest
        || !effective_changed_apps.is_empty();
    let config_changed = prev.config_tree_sha256 != cand.config_tree_sha256;
    let boot_critical_changed = prev.boot_critical_digest != cand.boot_critical_digest;
    let state_changed = prev.state_digest != cand.state_digest;

    let reasons = collect_config_transition_reasons(
        prev,
        cand,
        &effective_changed_apps,
        base_changed,
        apps_changed,
        config_changed,
        boot_critical_changed,
        state_changed,
    );
    let (reused_products, rebuilt_products) =
        partition_products(base_changed, apps_changed, config_changed);
    let (restart_units, deferred_next_start_units) =
        compute_unit_actions(&prev.units, &cand.units, &effective_changed_apps);
    let classification = classify_flags(
        base_changed,
        apps_changed,
        config_changed,
        boot_critical_changed,
        state_changed,
    );

    PlanReport {
        host: cand.host_name.clone(),
        target: cand.target.clone(),
        classification,
        reused_products,
        rebuilt_products,
        restart_units,
        deferred_next_start_units,
        reasons,
        state_violations: Vec::new(),
        config_tree_sha256: cand.config_tree_sha256.clone(),
        config_erofs_verity_digest: cand.config_erofs_verity_digest.clone(),
        boot_critical_digest: cand.boot_critical_digest.clone(),
        state_digest: cand.state_digest.clone(),
        runners: cand.boot_blockers.len(),
    }
}

/// Classifies a compiled candidate against a previously signed `seed.json`.
/// Fails closed whenever required product digests or authenticated previous
/// state contracts are unavailable (S1, S2): never speculatively guesses `live`
/// or bypasses `I7`.
#[allow(clippy::too_many_arguments)]
pub fn plan_against_seed(
    prev_seed: &SeedManifest,
    cand: &RenderedConfig,
    prev_rendered: Option<&RenderedConfig>,
    cand_built: Option<&BuiltProductDigests>,
    explicit_changed_apps: &BTreeSet<String>,
    existing_schemas: &BTreeMap<String, u32>,
    retained_fallbacks: &[&BTreeMap<String, StateContractSpec>],
) -> PlanReport {
    if prev_seed.host != cand.host_name || prev_seed.target != cand.target {
        return rejected_plan(
            cand,
            vec![BuildReason {
                product: "host".into(),
                field: "host.identity".into(),
                detail: format!(
                    "seed host/target {}/{} != candidate {}/{}",
                    prev_seed.host, prev_seed.target, cand.host_name, cand.target
                ),
            }],
        );
    }

    // Authenticate paired previous manifest against prev_seed when provided
    // (binding host, target, config EROFS, boot-critical, state, and app entries).
    // Note: seed.json does NOT bind raw base.packages or apps.*.source lists, so
    // `prev_rendered` authenticates config/state contracts only — never base/apps reuse (S1).
    if let Some(prev) = prev_rendered
        && let Some(err_reason) = authenticate_prev_rendered_against_seed(prev_seed, prev)
    {
        return rejected_plan(cand, vec![err_reason]);
    }

    // Enforce I7 BEFORE classifying any state transition (S2):
    // - with authenticated prev_rendered: compare prev_rendered.state_contracts -> cand
    // - without prev_rendered but unchanged state.digest: digest-matched cand.state_contracts
    //   ARE the previous contracts, so still check existing_schemas & retained_fallbacks
    // - without prev_rendered and changed state.digest: fail closed as MigrationRequired.
    let state_violations = if let Some(prev) = prev_rendered {
        check_state_contract_transition(
            &prev.state_contracts,
            &cand.state_contracts,
            existing_schemas,
            retained_fallbacks,
        )
    } else if prev_seed.products.state.digest == cand.state_digest {
        check_state_contract_transition(
            &cand.state_contracts,
            &cand.state_contracts,
            existing_schemas,
            retained_fallbacks,
        )
    } else {
        vec![StateContractViolation {
            path: "*".into(),
            rule: "unverified_state_change".into(),
            detail: "state.digest changed from previous seed without authenticated previous state contracts to verify I7 forward/rollback safety; pass --against-manifest or supply previous contracts".into(),
        }]
    };
    if !state_violations.is_empty() {
        return migration_plan(cand, state_violations);
    }

    let Some(built) = cand_built else {
        // Without built product digests, seed.json cannot verify base/apps unchanged (S1).
        let boot_critical_changed =
            prev_seed.products.config.boot_critical_digest != cand.boot_critical_digest;
        if boot_critical_changed {
            return PlanReport {
                host: cand.host_name.clone(),
                target: cand.target.clone(),
                classification: TransitionClass::TrialBoot,
                reused_products: Vec::new(),
                rebuilt_products: vec!["base".into(), "apps".into(), "config".into()],
                restart_units: Vec::new(),
                deferred_next_start_units: Vec::new(),
                reasons: vec![BuildReason {
                    product: "config".into(),
                    field: "config.boot_critical_digest".into(),
                    detail: "boot-critical digest differs from previous seed".into(),
                }],
                state_violations: Vec::new(),
                config_tree_sha256: cand.config_tree_sha256.clone(),
                config_erofs_verity_digest: cand.config_erofs_verity_digest.clone(),
                boot_critical_digest: cand.boot_critical_digest.clone(),
                state_digest: cand.state_digest.clone(),
                runners: cand.boot_blockers.len(),
            };
        }
        return rejected_plan(
            cand,
            vec![BuildReason {
                product: "seed".into(),
                field: "products.base,products.apps".into(),
                detail: "built base and apps product digests are required to classify against seed.json (seed.json does not bind raw manifest base/app lists)".into(),
            }],
        );
    };

    plan_against_seed_built(prev_seed, prev_rendered, cand, built, explicit_changed_apps)
}

fn authenticate_prev_rendered_against_seed(
    seed: &SeedManifest,
    prev: &RenderedConfig,
) -> Option<BuildReason> {
    if prev.host_name != seed.host || prev.target != seed.target {
        return Some(BuildReason {
            product: "seed".into(),
            field: "prev_manifest".into(),
            detail: format!(
                "previous manifest host/target {}/{} does not match seed {}/{}",
                prev.host_name, prev.target, seed.host, seed.target
            ),
        });
    }
    if prev.boot_critical_digest != seed.products.config.boot_critical_digest
        || prev.state_digest != seed.products.state.digest
        || prev.config_erofs_verity_digest != seed.products.config.erofs_verity_digest
    {
        return Some(BuildReason {
            product: "seed".into(),
            field: "prev_manifest".into(),
            detail: "previous manifest config/boot-critical/state digests do not match previous seed.json".into(),
        });
    }
    let prev_app_keys: BTreeSet<&String> = prev.apps.keys().collect();
    let seed_app_keys: BTreeSet<&String> = seed.products.apps.entries.keys().collect();
    if prev_app_keys != seed_app_keys
        || prev.apps.iter().any(|(name, spec)| {
            seed.products.apps.entries.get(name).is_none_or(|e| {
                e.rel_root != *name || e.binary != format!("{name}/{}", spec.binary)
            })
        })
    {
        return Some(BuildReason {
            product: "seed".into(),
            field: "prev_manifest".into(),
            detail: "previous manifest declared apps do not match seed products.apps.entries"
                .into(),
        });
    }
    None
}

fn plan_against_seed_built(
    prev_seed: &SeedManifest,
    prev_rendered: Option<&RenderedConfig>,
    cand: &RenderedConfig,
    built: &BuiltProductDigests,
    explicit_changed_apps: &BTreeSet<String>,
) -> PlanReport {
    // Reject stale or mismatched built config EROFS digest before classification (R2-3).
    if built.config_erofs_verity_digest != cand.config_erofs_verity_digest {
        return rejected_plan(
            cand,
            vec![BuildReason {
                product: "config".into(),
                field: "products.config".into(),
                detail: format!(
                    "built config_erofs_verity_digest '{}' does not match rendered candidate '{}'",
                    built.config_erofs_verity_digest, cand.config_erofs_verity_digest
                ),
            }],
        );
    }
    let base_changed = prev_seed.products.base.erofs_verity_digest
        != built.base_erofs_verity_digest
        || prev_seed.products.base.kernel_sha256 != built.kernel_sha256
        || prev_seed.products.base.initrd_sha256 != built.initrd_sha256
        || prev_seed.products.base.abi_id != built.base_abi_id;
    let active_base_abi = if base_changed {
        built.base_abi_id.as_str()
    } else {
        prev_seed.products.base.abi_id.as_str()
    };
    if built.apps_requires_base != active_base_abi {
        return rejected_plan(
            cand,
            vec![BuildReason {
                product: "apps".into(),
                field: "apps.requires_base".into(),
                detail: format!(
                    "apps.requires_base '{}' != base.abi_id '{}' (I12)",
                    built.apps_requires_base, active_base_abi
                ),
            }],
        );
    }

    let boot_critical_changed =
        prev_seed.products.config.boot_critical_digest != cand.boot_critical_digest;
    let state_changed = prev_seed.products.state.digest != cand.state_digest;
    let apps_changed = base_changed
        || prev_seed.products.apps.erofs_verity_digest != built.apps_erofs_verity_digest;
    let config_changed =
        prev_seed.products.config.erofs_verity_digest != built.config_erofs_verity_digest;

    // Gate app-driven consumer restarts strictly on an actual built app identity
    // or base ABI change so an unauthenticated prev_rendered app source diff can
    // never emit restarts alongside NoDeploy (R3-6).
    let mut effective_changed_apps = BTreeSet::new();
    if apps_changed {
        if let Some(prev) = prev_rendered {
            effective_changed_apps = derive_changed_apps(prev, cand, explicit_changed_apps);
        } else {
            effective_changed_apps.extend(explicit_changed_apps.iter().cloned());
        }
        if base_changed || effective_changed_apps.is_empty() {
            effective_changed_apps.extend(cand.apps.keys().cloned());
        }
    }

    let reasons = collect_seed_built_reasons(
        prev_rendered,
        cand,
        base_changed,
        apps_changed,
        config_changed,
        boot_critical_changed,
        state_changed,
    );
    let (reused_products, rebuilt_products) =
        partition_products(base_changed, apps_changed, config_changed);
    let (restart_units, deferred_next_start_units) = if let Some(prev) = prev_rendered {
        compute_unit_actions(&prev.units, &cand.units, &effective_changed_apps)
    } else {
        (
            compute_restart_units_for_apps(&cand.units, &effective_changed_apps, config_changed),
            Vec::new(),
        )
    };
    let classification = classify_flags(
        base_changed,
        apps_changed,
        config_changed,
        boot_critical_changed,
        state_changed,
    );

    PlanReport {
        host: cand.host_name.clone(),
        target: cand.target.clone(),
        classification,
        reused_products,
        rebuilt_products,
        restart_units,
        deferred_next_start_units,
        reasons,
        state_violations: Vec::new(),
        config_tree_sha256: cand.config_tree_sha256.clone(),
        config_erofs_verity_digest: cand.config_erofs_verity_digest.clone(),
        boot_critical_digest: cand.boot_critical_digest.clone(),
        state_digest: cand.state_digest.clone(),
        runners: cand.boot_blockers.len(),
    }
}

fn collect_seed_built_reasons(
    prev_rendered: Option<&RenderedConfig>,
    cand: &RenderedConfig,
    base_changed: bool,
    apps_changed: bool,
    config_changed: bool,
    boot_critical_changed: bool,
    state_changed: bool,
) -> Vec<BuildReason> {
    let mut reasons = Vec::new();
    if base_changed {
        reasons.push(BuildReason {
            product: "base".into(),
            field: "products.base".into(),
            detail: "base EROFS, kernel, initrd, or ABI digest changed".into(),
        });
    }
    if boot_critical_changed {
        reasons.push(BuildReason {
            product: "config".into(),
            field: "config.boot_critical_digest".into(),
            detail: "boot-critical digest changed".into(),
        });
    }
    if state_changed {
        reasons.push(BuildReason {
            product: "state".into(),
            field: "state.digest".into(),
            detail: "state digest changed".into(),
        });
    }
    if apps_changed {
        reasons.push(BuildReason {
            product: "apps".into(),
            field: "products.apps".into(),
            detail: "apps EROFS verity digest or base ABI changed".into(),
        });
    }
    if config_changed {
        if let Some(prev) = prev_rendered {
            collect_config_field_reasons(prev, cand, &mut reasons);
        } else {
            reasons.push(BuildReason {
                product: "config".into(),
                field: "products.config".into(),
                detail: "config EROFS verity digest changed".into(),
            });
        }
    }
    reasons
}

fn derive_changed_apps(
    prev: &RenderedConfig,
    cand: &RenderedConfig,
    explicit: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut changed = explicit.clone();
    let all_apps: BTreeSet<&String> = prev.apps.keys().chain(cand.apps.keys()).collect();
    for app in all_apps {
        if prev.apps.get(app) != cand.apps.get(app) {
            changed.insert(app.clone());
        }
    }
    changed
}

fn classify_flags(
    base_changed: bool,
    apps_changed: bool,
    config_changed: bool,
    boot_critical_changed: bool,
    state_changed: bool,
) -> TransitionClass {
    if !base_changed && !apps_changed && !config_changed && !boot_critical_changed && !state_changed
    {
        TransitionClass::NoDeploy
    } else if base_changed || boot_critical_changed || state_changed {
        TransitionClass::TrialBoot
    } else {
        TransitionClass::Live
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_config_transition_reasons(
    prev: &RenderedConfig,
    cand: &RenderedConfig,
    changed_apps: &BTreeSet<String>,
    base_changed: bool,
    apps_changed: bool,
    config_changed: bool,
    boot_critical_changed: bool,
    state_changed: bool,
) -> Vec<BuildReason> {
    let mut reasons = Vec::new();
    if base_changed {
        reasons.push(BuildReason {
            product: "base".into(),
            field: "base".into(),
            detail: "base package closure, kernel, or ABI changed".into(),
        });
    }
    if boot_critical_changed {
        reasons.push(BuildReason {
            product: "config".into(),
            field: "config.boot_critical_digest".into(),
            detail: "boot-critical host identity or accounts changed".into(),
        });
    }
    if state_changed {
        reasons.push(BuildReason {
            product: "state".into(),
            field: "state.digest".into(),
            detail: "persistent state or account contract digest changed".into(),
        });
    }
    if apps_changed {
        let app_list: Vec<String> = changed_apps
            .iter()
            .map(|a| redact_secrets_in_text(a))
            .collect();
        reasons.push(BuildReason {
            product: "apps".into(),
            field: if app_list.is_empty() {
                "apps".into()
            } else {
                format!("apps.{}", app_list.join(","))
            },
            detail: "app payload inputs, sources, or base ABI changed".into(),
        });
    }
    if config_changed {
        collect_config_field_reasons(prev, cand, &mut reasons);
    }
    reasons
}

fn migration_plan(
    cand: &RenderedConfig,
    state_violations: Vec<StateContractViolation>,
) -> PlanReport {
    let reasons = state_violations
        .iter()
        .map(|v| BuildReason {
            product: "state".into(),
            field: v.path.clone(),
            detail: v.detail.clone(),
        })
        .collect();
    PlanReport {
        host: cand.host_name.clone(),
        target: cand.target.clone(),
        classification: TransitionClass::MigrationRequired,
        reused_products: Vec::new(),
        rebuilt_products: Vec::new(),
        restart_units: Vec::new(),
        deferred_next_start_units: Vec::new(),
        reasons,
        state_violations,
        config_tree_sha256: cand.config_tree_sha256.clone(),
        config_erofs_verity_digest: cand.config_erofs_verity_digest.clone(),
        boot_critical_digest: cand.boot_critical_digest.clone(),
        state_digest: cand.state_digest.clone(),
        runners: cand.boot_blockers.len(),
    }
}

fn rejected_plan(cand: &RenderedConfig, reasons: Vec<BuildReason>) -> PlanReport {
    PlanReport {
        host: cand.host_name.clone(),
        target: cand.target.clone(),
        classification: TransitionClass::Rejected,
        reused_products: Vec::new(),
        rebuilt_products: Vec::new(),
        restart_units: Vec::new(),
        deferred_next_start_units: Vec::new(),
        reasons,
        state_violations: Vec::new(),
        config_tree_sha256: cand.config_tree_sha256.clone(),
        config_erofs_verity_digest: cand.config_erofs_verity_digest.clone(),
        boot_critical_digest: cand.boot_critical_digest.clone(),
        state_digest: cand.state_digest.clone(),
        runners: cand.boot_blockers.len(),
    }
}

fn partition_products(
    base_changed: bool,
    apps_changed: bool,
    config_changed: bool,
) -> (Vec<String>, Vec<String>) {
    let mut reused = Vec::new();
    let mut rebuilt = Vec::new();
    for (name, changed) in [
        ("base", base_changed),
        ("apps", apps_changed),
        ("config", config_changed),
    ] {
        if changed {
            rebuilt.push(name.into());
        } else {
            reused.push(name.into());
        }
    }
    (reused, rebuilt)
}

fn collect_config_field_reasons(
    prev: &RenderedConfig,
    cand: &RenderedConfig,
    reasons: &mut Vec<BuildReason>,
) {
    let mut emitted_specific = false;
    if let (Some(pu), Some(cu)) = (
        prev.units.get("m1-probe.service"),
        cand.units.get("m1-probe.service"),
    ) {
        if pu.message != cu.message {
            reasons.push(BuildReason {
                product: "config".into(),
                field: "[modules.app_service].message".into(),
                detail: "m1-probe.service message changed".into(),
            });
            emitted_specific = true;
        }
        if pu.socket != cu.socket {
            reasons.push(BuildReason {
                product: "config".into(),
                field: "[modules.app_service].socket".into(),
                detail: "m1-probe.service socket changed".into(),
            });
            emitted_specific = true;
        }
        if pu.timeout_stop_secs != cu.timeout_stop_secs {
            reasons.push(BuildReason {
                product: "config".into(),
                field: "[modules.app_service].stop_timeout".into(),
                detail: "m1-probe.service stop_timeout changed".into(),
            });
            emitted_specific = true;
        }
    }
    if prev.boot_blockers != cand.boot_blockers {
        reasons.push(BuildReason {
            product: "config".into(),
            field: "boot.json".into(),
            detail: "runner BootBlocker inventory changed".into(),
        });
        emitted_specific = true;
    }
    if prev.files.get("runners.json") != cand.files.get("runners.json") {
        reasons.push(BuildReason {
            product: "config".into(),
            field: "runners.json".into(),
            detail: "runner definition changed (live next-start)".into(),
        });
        emitted_specific = true;
    }
    if prev.files.get("deploy.json") != cand.files.get("deploy.json") {
        reasons.push(BuildReason {
            product: "config".into(),
            field: "deploy.json".into(),
            detail: "host.timezone or deploy.confirm_seconds changed".into(),
        });
        emitted_specific = true;
    }
    if !emitted_specific {
        let mut changed_files = Vec::new();
        let all_keys: BTreeSet<&String> = prev.files.keys().chain(cand.files.keys()).collect();
        for key in all_keys {
            if prev.files.get(key) != cand.files.get(key) {
                changed_files.push(key.as_str());
            }
        }
        reasons.push(BuildReason {
            product: "config".into(),
            field: changed_files.join(","),
            detail: "rendered config tree changed".into(),
        });
    }
}

fn compute_unit_actions(
    prev_units: &BTreeMap<String, UnitSpec>,
    cand_units: &BTreeMap<String, UnitSpec>,
    changed_apps: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut restart = Vec::new();
    let mut deferred = Vec::new();

    for (name, cu) in cand_units {
        let spec_changed = prev_units.get(name) != Some(cu);
        let app_changed = match &cu.exec {
            UnitExec::AppRef { app_ref, .. } => changed_apps.contains(&app_ref.app),
            UnitExec::Static { .. } => false,
        };
        if spec_changed || app_changed {
            match cu.restart_policy {
                RestartPolicy::RestartOnChange => restart.push(name.clone()),
                RestartPolicy::NeverRestartLive => deferred.push(name.clone()),
            }
        }
    }
    (restart, deferred)
}

fn compute_restart_units_for_apps(
    cand_units: &BTreeMap<String, UnitSpec>,
    changed_apps: &BTreeSet<String>,
    config_changed: bool,
) -> Vec<String> {
    let mut restart = Vec::new();
    for (name, cu) in cand_units {
        if cu.restart_policy != RestartPolicy::RestartOnChange {
            continue;
        }
        let app_changed = match &cu.exec {
            UnitExec::AppRef { app_ref, .. } => changed_apps.contains(&app_ref.app),
            UnitExec::Static { .. } => false,
        };
        if config_changed || app_changed {
            restart.push(name.clone());
        }
    }
    restart
}
