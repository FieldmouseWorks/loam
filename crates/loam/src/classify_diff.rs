use std::collections::{BTreeMap, BTreeSet};

use crate::classify::{BuildReason, TransitionClass};
use crate::diag::redact_secrets_in_text;
use crate::ir::{RestartPolicy, UnitExec, UnitSpec};
use crate::render::RenderedConfig;

pub(crate) fn collect_seed_built_reasons(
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
        reasons.push(BuildReason::new(
            "base",
            "products.base",
            "base EROFS, kernel, initrd, or ABI digest changed",
        ));
    }
    if boot_critical_changed {
        reasons.push(BuildReason::new(
            "config",
            "config.boot_critical_digest",
            "boot-critical digest changed",
        ));
    }
    if state_changed {
        reasons.push(BuildReason::new(
            "state",
            "state.digest",
            "state digest changed",
        ));
    }
    if apps_changed {
        reasons.push(BuildReason::new(
            "apps",
            "products.apps",
            "apps EROFS verity digest or base ABI changed",
        ));
    }
    if config_changed {
        if let Some(prev) = prev_rendered {
            collect_config_field_reasons(prev, cand, &mut reasons);
        } else {
            reasons.push(BuildReason::new(
                "config",
                "products.config",
                "config EROFS verity digest changed",
            ));
        }
    }
    reasons
}

pub(crate) fn derive_changed_apps(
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

pub(crate) fn classify_flags(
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
pub(crate) fn collect_config_transition_reasons(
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
        reasons.push(BuildReason::new(
            "base",
            "base",
            "base package closure, kernel, or ABI changed",
        ));
    }
    if boot_critical_changed {
        reasons.push(BuildReason::new(
            "config",
            "config.boot_critical_digest",
            "boot-critical host identity or accounts changed",
        ));
    }
    if state_changed {
        reasons.push(BuildReason::new(
            "state",
            "state.digest",
            "persistent state or account contract digest changed",
        ));
    }
    if apps_changed {
        let app_list: Vec<String> = changed_apps
            .iter()
            .map(|a| redact_secrets_in_text(a))
            .collect();
        let field = if app_list.is_empty() {
            "apps".to_string()
        } else {
            format!("apps.{}", app_list.join(","))
        };
        reasons.push(BuildReason::new(
            "apps",
            field,
            "app payload inputs, sources, or base ABI changed",
        ));
    }
    if config_changed {
        collect_config_field_reasons(prev, cand, &mut reasons);
    }
    reasons
}

pub(crate) fn partition_products(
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

pub(crate) fn collect_config_field_reasons(
    prev: &RenderedConfig,
    cand: &RenderedConfig,
    reasons: &mut Vec<BuildReason>,
) {
    let start_len = reasons.len();
    if let (Some(pu), Some(cu)) = (
        prev.units.get("m1-probe.service"),
        cand.units.get("m1-probe.service"),
    ) {
        if pu.message != cu.message {
            reasons.push(BuildReason::new(
                "config",
                "[modules.app_service].message",
                "m1-probe.service message changed",
            ));
        }
        if pu.socket != cu.socket {
            reasons.push(BuildReason::new(
                "config",
                "[modules.app_service].socket",
                "m1-probe.service socket changed",
            ));
        }
        if pu.timeout_stop_secs != cu.timeout_stop_secs {
            reasons.push(BuildReason::new(
                "config",
                "[modules.app_service].stop_timeout",
                "m1-probe.service stop_timeout changed",
            ));
        }
    }
    if prev.boot_blockers != cand.boot_blockers {
        reasons.push(BuildReason::new(
            "config",
            "boot.json",
            "runner BootBlocker inventory changed",
        ));
    }
    if prev.files.get("runners.json") != cand.files.get("runners.json") {
        reasons.push(BuildReason::new(
            "config",
            "runners.json",
            "runner definition changed (live next-start)",
        ));
    }
    if prev.files.get("deploy.json") != cand.files.get("deploy.json") {
        reasons.push(BuildReason::new(
            "config",
            "deploy.json",
            "host.timezone or deploy.confirm_seconds changed",
        ));
    }
    if reasons.len() == start_len {
        let changed_files: Vec<&str> = prev
            .files
            .keys()
            .chain(cand.files.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|k| prev.files.get(*k) != cand.files.get(*k))
            .map(String::as_str)
            .collect();
        reasons.push(BuildReason::new(
            "config",
            changed_files.join(","),
            "rendered config tree changed",
        ));
    }
}

pub(crate) fn compute_unit_actions(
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

pub(crate) fn compute_restart_units_for_apps(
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
