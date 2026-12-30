use std::collections::{BTreeMap, BTreeSet};

use loam_core::app_ref::AppEntry;
use loam_core::boot_auth::{DEFAULT_CMDLINE_POLICY, compute_boot_id, compute_boot_id_from_fields};
use loam_core::seed::{
    AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SEED_FORMAT, SeedManifest,
    SeedProducts, StateProduct,
};
pub use loam_core::state_contract::{
    StateContractSpec, StateContractViolation, check_state_contract_transition,
};
use serde::{Deserialize, Serialize};

use crate::classify_diff::{
    classify_flags, collect_config_transition_reasons, collect_seed_built_reasons,
    compute_restart_units_for_apps, compute_unit_actions, derive_changed_apps, partition_products,
};
use crate::ir::RestartPolicy;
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

impl BuildReason {
    pub(crate) fn new(
        product: impl Into<String>,
        field: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            product: product.into(),
            field: field.into(),
            detail: detail.into(),
        }
    }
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

/// Optional already-built product digests supplied by `loam build` or verified
/// candidate `seed.json` when classifying against a previously signed `seed.json`.
#[derive(Debug, Clone)]
pub struct BuiltProductDigests {
    pub policy_epoch: u64,
    pub base_erofs_verity_digest: String,
    pub base_abi_id: String,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    pub microcode_sha256: Option<String>,
    pub cmdline_policy: Option<String>,
    pub apps_erofs_verity_digest: String,
    pub apps_requires_base: String,
    pub apps_entries: BTreeMap<String, AppEntry>,
    pub config_erofs_verity_digest: String,
}

impl BuiltProductDigests {
    pub fn from_seed(seed: &SeedManifest) -> Self {
        Self {
            policy_epoch: seed.policy_epoch,
            base_erofs_verity_digest: seed.products.base.erofs_verity_digest.clone(),
            base_abi_id: seed.products.base.abi_id.clone(),
            kernel_sha256: seed.products.base.kernel_sha256.clone(),
            initrd_sha256: seed.products.base.initrd_sha256.clone(),
            microcode_sha256: seed.products.base.microcode_sha256.clone(),
            cmdline_policy: seed.products.base.cmdline_policy.clone(),
            apps_erofs_verity_digest: seed.products.apps.erofs_verity_digest.clone(),
            apps_requires_base: seed.products.apps.requires_base.clone(),
            apps_entries: seed.products.apps.entries.clone(),
            config_erofs_verity_digest: seed.products.config.erofs_verity_digest.clone(),
        }
    }
}

impl PlanReport {
    #[allow(clippy::too_many_arguments)]
    fn for_candidate(
        cand: &RenderedConfig,
        classification: TransitionClass,
        reused_products: Vec<String>,
        rebuilt_products: Vec<String>,
        restart_units: Vec<String>,
        deferred_next_start_units: Vec<String>,
        reasons: Vec<BuildReason>,
        state_violations: Vec<StateContractViolation>,
    ) -> Self {
        Self {
            host: cand.host_name.clone(),
            target: cand.target.clone(),
            classification,
            reused_products,
            rebuilt_products,
            restart_units,
            deferred_next_start_units,
            reasons,
            state_violations,
            config_tree_sha256: cand.config_tree_sha256.clone(),
            config_erofs_verity_digest: cand.config_erofs_verity_digest.clone(),
            boot_critical_digest: cand.boot_critical_digest.clone(),
            state_digest: cand.state_digest.clone(),
            runners: cand.boot_blockers.len(),
        }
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
    PlanReport::for_candidate(
        cand,
        TransitionClass::TrialBoot,
        Vec::new(),
        vec!["base".into(), "apps".into(), "config".into()],
        restart_units,
        Vec::new(),
        vec![BuildReason {
            product: "base".into(),
            field: "initial".into(),
            detail: "no prior deployment specified; full trial boot required".into(),
        }],
        Vec::new(),
    )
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

    PlanReport::for_candidate(
        cand,
        classification,
        reused_products,
        rebuilt_products,
        restart_units,
        deferred_next_start_units,
        reasons,
        Vec::new(),
    )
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

    // Shared classification order (M2_SPEC.md §6.2, S5):
    // 1. Host/target binding & prev_rendered authentication (above).
    // 2. Built config digest consistency & candidate internal ABI compatibility
    //    (built.apps_requires_base == built.base_abi_id) BEFORE I7!
    if let Some(built) = cand_built
        && let Some(rej) = validate_cand_built_prerequisites(cand, built)
    {
        return rej;
    }

    // 3. Enforce I7 BEFORE classifying any state transition (S2):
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
            return PlanReport::for_candidate(
                cand,
                TransitionClass::TrialBoot,
                Vec::new(),
                vec!["base".into(), "apps".into(), "config".into()],
                Vec::new(),
                Vec::new(),
                vec![BuildReason {
                    product: "config".into(),
                    field: "config.boot_critical_digest".into(),
                    detail: "boot-critical digest differs from previous seed".into(),
                }],
                Vec::new(),
            );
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

struct SeedBuiltFlags {
    base_changed: bool,
    base_abi_changed: bool,
    apps_changed: bool,
    config_changed: bool,
    boot_critical_changed: bool,
    state_changed: bool,
    boot_id_changed: bool,
    products_equal: bool,
    policy_epoch_changed: bool,
}

fn compute_seed_built_flags(
    prev_seed: &SeedManifest,
    cand: &RenderedConfig,
    built: &BuiltProductDigests,
) -> Result<SeedBuiltFlags, BuildReason> {
    let prev_boot_id = compute_boot_id(prev_seed).map_err(|e| BuildReason {
        product: "base".into(),
        field: "boot_id".into(),
        detail: format!("computing previous boot_id: {e}"),
    })?;
    let cand_cmdline_policy = built
        .cmdline_policy
        .as_deref()
        .unwrap_or(DEFAULT_CMDLINE_POLICY);
    let cand_boot_id = compute_boot_id_from_fields(
        &cand.target,
        &cand.host_name,
        &built.kernel_sha256,
        &built.initrd_sha256,
        built.microcode_sha256.as_deref(),
        cand_cmdline_policy,
        &built.base_erofs_verity_digest,
        &cand.boot_critical_digest,
        &cand.state_digest,
    )
    .map_err(|e| BuildReason {
        product: "base".into(),
        field: "boot_id".into(),
        detail: format!("computing candidate boot_id: {e}"),
    })?;

    // Compare computed boot IDs directly per M2_SPEC.md §6.2 (S5): never fold
    // base.abi_id into boot_id_changed so same-boot_id ABI mismatches reach the
    // running-ABI rejection gate rather than misclassifying as TrialBoot.
    let boot_id_changed = prev_boot_id != cand_boot_id;

    let cand_products = SeedProducts {
        base: BaseProduct {
            erofs_verity_digest: built.base_erofs_verity_digest.clone(),
            image_format: EROFS_IMAGE_FORMAT.into(),
            kernel_sha256: built.kernel_sha256.clone(),
            initrd_sha256: built.initrd_sha256.clone(),
            abi_id: built.base_abi_id.clone(),
            microcode_sha256: built.microcode_sha256.clone(),
            cmdline_policy: built.cmdline_policy.clone(),
        },
        apps: AppsProduct {
            erofs_verity_digest: built.apps_erofs_verity_digest.clone(),
            image_format: EROFS_IMAGE_FORMAT.into(),
            requires_base: built.apps_requires_base.clone(),
            entries: built.apps_entries.clone(),
        },
        config: ConfigProduct {
            erofs_verity_digest: built.config_erofs_verity_digest.clone(),
            image_format: EROFS_IMAGE_FORMAT.into(),
            boot_critical_digest: cand.boot_critical_digest.clone(),
        },
        state: StateProduct {
            digest: cand.state_digest.clone(),
        },
    };
    let products_equal = prev_seed.matches_deployment_relevant(
        SEED_FORMAT,
        &cand.target,
        &cand.host_name,
        &cand_products,
    );

    let prev_cmdline_policy = prev_seed
        .products
        .base
        .cmdline_policy
        .as_deref()
        .unwrap_or(DEFAULT_CMDLINE_POLICY);
    let base_abi_changed = prev_seed.products.base.abi_id != cand_products.base.abi_id;
    let base_changed = prev_seed.products.base.erofs_verity_digest
        != cand_products.base.erofs_verity_digest
        || prev_seed.products.base.kernel_sha256 != cand_products.base.kernel_sha256
        || prev_seed.products.base.initrd_sha256 != cand_products.base.initrd_sha256
        || base_abi_changed
        || prev_seed.products.base.microcode_sha256 != cand_products.base.microcode_sha256
        || prev_cmdline_policy != cand_cmdline_policy;
    let boot_critical_changed =
        prev_seed.products.config.boot_critical_digest != cand.boot_critical_digest;
    let state_changed = prev_seed.products.state.digest != cand.state_digest;
    // Separate deployment metadata representation equality from app invalidation (R2-3):
    // apps are invalidated ONLY when apps product fields or base ABI actually change.
    let apps_changed = base_abi_changed || prev_seed.products.apps != cand_products.apps;
    let config_changed = prev_seed.products.config != cand_products.config;
    let policy_epoch_changed = built.policy_epoch != prev_seed.policy_epoch;

    Ok(SeedBuiltFlags {
        base_changed,
        base_abi_changed,
        apps_changed,
        config_changed,
        boot_critical_changed,
        state_changed,
        boot_id_changed,
        products_equal,
        policy_epoch_changed,
    })
}

fn validate_cand_built_prerequisites(
    cand: &RenderedConfig,
    built: &BuiltProductDigests,
) -> Option<PlanReport> {
    if built.config_erofs_verity_digest != cand.config_erofs_verity_digest {
        return Some(rejected_plan(
            cand,
            vec![BuildReason {
                product: "config".into(),
                field: "products.config".into(),
                detail: format!(
                    "built config_erofs_verity_digest '{}' does not match rendered candidate '{}'",
                    built.config_erofs_verity_digest, cand.config_erofs_verity_digest
                ),
            }],
        ));
    }
    if built.apps_requires_base != built.base_abi_id {
        return Some(rejected_plan(
            cand,
            vec![BuildReason {
                product: "apps".into(),
                field: "apps.requires_base".into(),
                detail: format!(
                    "candidate apps.requires_base '{}' != candidate base.abi_id '{}' (I12)",
                    built.apps_requires_base, built.base_abi_id
                ),
            }],
        ));
    }
    None
}

fn plan_equal_products_live_or_no_deploy(
    prev_seed: &SeedManifest,
    cand: &RenderedConfig,
    built: &BuiltProductDigests,
    policy_epoch_changed: bool,
) -> PlanReport {
    let (classification, reasons) = if policy_epoch_changed {
        (
            TransitionClass::Live,
            vec![BuildReason {
                product: "policy".into(),
                field: "policy_epoch".into(),
                detail: format!(
                    "policy_epoch increased from {} to {} (policy-only live update)",
                    prev_seed.policy_epoch, built.policy_epoch
                ),
            }],
        )
    } else {
        (TransitionClass::NoDeploy, Vec::new())
    };
    PlanReport::for_candidate(
        cand,
        classification,
        vec!["base".into(), "apps".into(), "config".into()],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        reasons,
        Vec::new(),
    )
}

fn check_same_boot_id_live_gates(
    prev_seed: &SeedManifest,
    cand: &RenderedConfig,
    built: &BuiltProductDigests,
    flags: &SeedBuiltFlags,
) -> Option<PlanReport> {
    if flags.boot_id_changed {
        return None;
    }
    if built.apps_requires_base != prev_seed.products.base.abi_id
        || built.base_abi_id != prev_seed.products.base.abi_id
    {
        return Some(rejected_plan(
            cand,
            vec![BuildReason {
                product: "apps".into(),
                field: "apps.requires_base".into(),
                detail: format!(
                    "apps.requires_base '{}' / base.abi_id '{}' != running base.abi_id '{}' (I12)",
                    built.apps_requires_base, built.base_abi_id, prev_seed.products.base.abi_id
                ),
            }],
        ));
    }
    if built.policy_epoch < prev_seed.policy_epoch {
        return Some(rejected_plan(
            cand,
            vec![BuildReason {
                product: "policy".into(),
                field: "policy_epoch".into(),
                detail: format!(
                    "candidate policy_epoch {} < running policy_epoch {} (I11)",
                    built.policy_epoch, prev_seed.policy_epoch
                ),
            }],
        ));
    }
    if flags.products_equal {
        return Some(plan_equal_products_live_or_no_deploy(
            prev_seed,
            cand,
            built,
            flags.policy_epoch_changed,
        ));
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
    let flags = match compute_seed_built_flags(prev_seed, cand, built) {
        Ok(f) => f,
        Err(reason) => return rejected_plan(cand, vec![reason]),
    };

    // 4/5/7. When boot_id is unchanged (live candidate), enforce running base ABI
    // equality (S5), policy_epoch floor (S6), and equal-products NoDeploy/Live.
    if let Some(early) = check_same_boot_id_live_gates(prev_seed, cand, built, &flags) {
        return early;
    }

    // Gate app-driven consumer restarts strictly on an actual built app identity
    // or base ABI change so an unauthenticated prev_rendered app source diff or
    // default-policy metadata representation change never emits restarts (R3-6, R2-3).
    let mut effective_changed_apps = BTreeSet::new();
    if flags.apps_changed {
        if let Some(prev) = prev_rendered {
            effective_changed_apps = derive_changed_apps(prev, cand, explicit_changed_apps);
        } else {
            effective_changed_apps.extend(explicit_changed_apps.iter().cloned());
        }
        if flags.base_abi_changed || effective_changed_apps.is_empty() {
            effective_changed_apps.extend(cand.apps.keys().cloned());
        }
    }

    let mut reasons = collect_seed_built_reasons(
        prev_rendered,
        cand,
        flags.base_changed,
        flags.apps_changed,
        flags.config_changed,
        flags.boot_critical_changed,
        flags.state_changed,
    );
    if !flags.products_equal
        && !flags.base_changed
        && !flags.apps_changed
        && !flags.config_changed
        && !flags.boot_critical_changed
        && !flags.state_changed
    {
        reasons.push(BuildReason::new(
            "base",
            "base.cmdline_policy",
            "default cmdline_policy representation changed without affecting boot_id or products",
        ));
    }
    if flags.policy_epoch_changed {
        reasons.push(BuildReason {
            product: "policy".into(),
            field: "policy_epoch".into(),
            detail: format!(
                "policy_epoch changed from {} to {}",
                prev_seed.policy_epoch, built.policy_epoch
            ),
        });
    }
    let (reused_products, rebuilt_products) =
        partition_products(flags.base_changed, flags.apps_changed, flags.config_changed);
    let (restart_units, deferred_next_start_units) = if let Some(prev) = prev_rendered {
        compute_unit_actions(&prev.units, &cand.units, &effective_changed_apps)
    } else {
        (
            compute_restart_units_for_apps(
                &cand.units,
                &effective_changed_apps,
                flags.config_changed,
            ),
            Vec::new(),
        )
    };
    let classification = if flags.boot_id_changed {
        TransitionClass::TrialBoot
    } else {
        TransitionClass::Live
    };

    PlanReport::for_candidate(
        cand,
        classification,
        reused_products,
        rebuilt_products,
        restart_units,
        deferred_next_start_units,
        reasons,
        Vec::new(),
    )
}

fn migration_plan(
    cand: &RenderedConfig,
    state_violations: Vec<StateContractViolation>,
) -> PlanReport {
    let reasons = state_violations
        .iter()
        .map(|v| BuildReason::new("state", v.path.clone(), v.detail.clone()))
        .collect();
    PlanReport::for_candidate(
        cand,
        TransitionClass::MigrationRequired,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        reasons,
        state_violations,
    )
}

fn rejected_plan(cand: &RenderedConfig, reasons: Vec<BuildReason>) -> PlanReport {
    PlanReport::for_candidate(
        cand,
        TransitionClass::Rejected,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        reasons,
        Vec::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linker::compile_manifest_file;
    use crate::render::render_config;
    use loam_core::app_ref::AppEntry;
    use loam_core::seed::{
        AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence, SeedProducts,
        StateProduct, UnsignedSeedManifest, generate_ed25519_keypair, sign_seed,
    };
    use std::path::PathBuf;

    fn fixture_rendered() -> RenderedConfig {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/m1-host.toml");
        let linked = compile_manifest_file(&p).expect("compile fixture");
        render_config(&linked).expect("render fixture")
    }

    fn seed_for(
        r: &RenderedConfig,
        base_hex: char,
        abi_hex: char,
        req_hex: char,
        microcode: Option<String>,
        cmdline_policy: Option<String>,
        git_rev: Option<&str>,
    ) -> SeedManifest {
        let (sk, _) = generate_ed25519_keypair().unwrap();
        let bh = base_hex.to_string().repeat(64);
        let ah = abi_hex.to_string().repeat(64);
        let rh = req_hex.to_string().repeat(64);
        let entries = r
            .apps
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    AppEntry {
                        rel_root: k.clone(),
                        binary: format!("{k}/{}", v.binary),
                    },
                )
            })
            .collect();
        let unsigned = UnsignedSeedManifest {
            format: 1,
            target: r.target.clone(),
            host: r.host_name.clone(),
            policy_epoch: 1,
            products: SeedProducts {
                base: BaseProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{bh}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    kernel_sha256: format!("sha256:{bh}"),
                    initrd_sha256: format!("sha256:{bh}"),
                    abi_id: format!("sha256:{ah}"),
                    microcode_sha256: microcode,
                    cmdline_policy,
                },
                apps: AppsProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{bh}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    requires_base: format!("sha256:{rh}"),
                    entries,
                },
                config: ConfigProduct {
                    erofs_verity_digest: r.config_erofs_verity_digest.clone(),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    boot_critical_digest: r.boot_critical_digest.clone(),
                },
                state: StateProduct {
                    digest: r.state_digest.clone(),
                },
            },
            evidence: SeedEvidence {
                host_git_rev: git_rev.map(ToString::to_string),
                lock_sha256: format!("sha256:{bh}"),
                built_at: "2026-12-29T00:00:00Z".into(),
            },
        };
        sign_seed(unsigned, &sk, "k1").unwrap().0
    }

    #[test]
    fn shared_classification_handles_paired_base_apps_microcode_cmdline_and_evidence_only() {
        let r = fixture_rendered();
        let prev = seed_for(&r, 'a', 'a', 'a', None, None, Some("rev1"));
        let alt_evidence = seed_for(&r, 'a', 'a', 'a', None, None, Some("rev2"));
        assert!(prev.deployment_relevant_eq(&alt_evidence));

        // 1. Evidence-only edit -> NoDeploy (R2-19).
        let built_same = BuiltProductDigests::from_seed(&alt_evidence);
        let p_ev = plan_against_seed(
            &prev,
            &r,
            Some(&r),
            Some(&built_same),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(p_ev.classification, TransitionClass::NoDeploy);
        assert!(p_ev.restart_units.is_empty());

        // 2. Valid paired base+apps upgrade (new ABI 'b' on both, changed base EROFS) -> TrialBoot (S21).
        let mut paired_built = built_same.clone();
        paired_built.base_erofs_verity_digest = format!("fsverity-sha256:{}", "b".repeat(64));
        paired_built.base_abi_id = format!("sha256:{}", "b".repeat(64));
        paired_built.kernel_sha256 = format!("sha256:{}", "b".repeat(64));
        paired_built.initrd_sha256 = format!("sha256:{}", "b".repeat(64));
        paired_built.apps_erofs_verity_digest = format!("fsverity-sha256:{}", "b".repeat(64));
        paired_built.apps_requires_base = format!("sha256:{}", "b".repeat(64));
        let p_paired = plan_against_seed(
            &prev,
            &r,
            Some(&r),
            Some(&paired_built),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(p_paired.classification, TransitionClass::TrialBoot);

        // 3. Microcode or cmdline_policy change -> TrialBoot (S21).
        let mut ucode_built = built_same.clone();
        ucode_built.microcode_sha256 = Some(format!("sha256:{}", "c".repeat(64)));
        let p_ucode = plan_against_seed(
            &prev,
            &r,
            Some(&r),
            Some(&ucode_built),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(p_ucode.classification, TransitionClass::TrialBoot);

        let mut cmdline_built = built_same;
        cmdline_built.cmdline_policy = Some("loam-hardened-v2".into());
        let p_cmd = plan_against_seed(
            &prev,
            &r,
            Some(&r),
            Some(&cmdline_built),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(p_cmd.classification, TransitionClass::TrialBoot);
    }

    #[test]
    fn shared_classification_enforces_epoch_and_same_boot_id_abi_order() {
        let r = fixture_rendered();
        let prev = seed_for(&r, 'a', 'a', 'a', None, None, Some("rev1"));
        let built_same = BuiltProductDigests::from_seed(&prev);

        // Policy-epoch-only increase -> Live with zero restarts & all products reused (S6).
        let mut epoch_up = built_same.clone();
        epoch_up.policy_epoch = prev.policy_epoch + 1;
        let p_epoch = plan_against_seed(
            &prev,
            &r,
            Some(&r),
            Some(&epoch_up),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(p_epoch.classification, TransitionClass::Live);
        assert_eq!(p_epoch.reused_products, vec!["base", "apps", "config"]);
        assert!(p_epoch.rebuilt_products.is_empty());
        assert!(p_epoch.restart_units.is_empty());
        assert!(p_epoch.deferred_next_start_units.is_empty());

        // Policy-epoch downgrade on same boot_id -> Rejected.
        let mut epoch_down = built_same.clone();
        epoch_down.policy_epoch = 0;
        let p_epoch_down = plan_against_seed(
            &prev,
            &r,
            Some(&r),
            Some(&epoch_down),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(p_epoch_down.classification, TransitionClass::Rejected);

        // Same boot_id with changed, internally matching ABI fields -> Rejected, NOT TrialBoot (S5).
        let mut same_boot_abi_drift = built_same.clone();
        same_boot_abi_drift.base_abi_id = format!("sha256:{}", "b".repeat(64));
        same_boot_abi_drift.apps_requires_base = format!("sha256:{}", "b".repeat(64));
        let p_abi_drift = plan_against_seed(
            &prev,
            &r,
            Some(&r),
            Some(&same_boot_abi_drift),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(p_abi_drift.classification, TransitionClass::Rejected);

        // Candidate internal ABI mismatch evaluated BEFORE I7 (S5).
        let mut internal_abi_bad = built_same;
        internal_abi_bad.apps_requires_base = format!("sha256:{}", "d".repeat(64));
        let bad_schemas = BTreeMap::from([("/home/dev".into(), 99u32)]);
        let p_abi_before_i7 = plan_against_seed(
            &prev,
            &r,
            Some(&r),
            Some(&internal_abi_bad),
            &BTreeSet::new(),
            &bad_schemas,
            &[],
        );
        assert_eq!(p_abi_before_i7.classification, TransitionClass::Rejected);
    }

    #[test]
    fn default_cmdline_policy_representation_does_not_invalidate_apps() {
        // R2-3: Changing cmdline_policy between omitted (None) and explicit
        // "loam-default-v1" in EITHER direction preserves boot_id and must NOT
        // invalidate base/apps or schedule consumer restarts.
        let r = fixture_rendered();
        let prev = seed_for(&r, 'a', 'a', 'a', None, None, Some("rev1"));
        let mut explicit_default = BuiltProductDigests::from_seed(&prev);
        explicit_default.cmdline_policy = Some(DEFAULT_CMDLINE_POLICY.into());
        let p_none_to_explicit = plan_against_seed(
            &prev,
            &r,
            Some(&r),
            Some(&explicit_default),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(p_none_to_explicit.classification, TransitionClass::Live);
        assert_eq!(
            p_none_to_explicit.reused_products,
            vec!["base", "apps", "config"]
        );
        assert!(p_none_to_explicit.rebuilt_products.is_empty());
        assert!(p_none_to_explicit.restart_units.is_empty());
        assert!(p_none_to_explicit.deferred_next_start_units.is_empty());

        let prev_explicit = seed_for(
            &r,
            'a',
            'a',
            'a',
            None,
            Some(DEFAULT_CMDLINE_POLICY.into()),
            Some("rev1"),
        );
        let mut omitted_default = BuiltProductDigests::from_seed(&prev_explicit);
        omitted_default.cmdline_policy = None;
        let p_explicit_to_none = plan_against_seed(
            &prev_explicit,
            &r,
            Some(&r),
            Some(&omitted_default),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(p_explicit_to_none.classification, TransitionClass::Live);
        assert_eq!(
            p_explicit_to_none.reused_products,
            vec!["base", "apps", "config"]
        );
        assert!(p_explicit_to_none.rebuilt_products.is_empty());
        assert!(p_explicit_to_none.restart_units.is_empty());
        assert!(p_explicit_to_none.deferred_next_start_units.is_empty());
    }
}
