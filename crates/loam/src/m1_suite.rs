use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde::Serialize;

use crate::tier1::{EXPECTED_SIX_RUNNERS, Tier1SuiteReport, run_tier1_compiler_suite};
use crate::tier2::{Tier2SuiteReport, run_tier2_userspace_suite};
use crate::tier3::{Tier3SuiteReport, run_tier3_boot_suite};

#[derive(Debug, Clone, Serialize)]
pub struct CriterionSignoff {
    pub passed: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct M1SignoffReport {
    pub ok: bool,
    pub criteria: BTreeMap<String, CriterionSignoff>,
    pub tier1: Tier1SuiteReport,
    pub tier2: Tier2SuiteReport,
    pub tier3: Tier3SuiteReport,
}

/// Runs the complete offline Milestone 1 executable sign-off ladder across
/// Tier 1 (`E4`–`E6`), Tier 2 (`E2`–`E3`), and Tier 3 (`E1`, `E4`, full
/// 3-product `E7`, `E8`) and maps every exit criterion `E1`..`E8` explicitly.
pub fn run_m1_all_tiers_suite(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
) -> Result<M1SignoffReport> {
    let tier1 = run_tier1_compiler_suite(manifest_path)?;
    let tier2 = run_tier2_userspace_suite(manifest_path, lock_path, scratch_dir)?;
    let tier3 = run_tier3_boot_suite(manifest_path, lock_path, scratch_dir)?;
    Ok(assemble_m1_signoff(tier1, tier2, tier3))
}

pub(crate) fn assemble_m1_signoff(
    tier1: Tier1SuiteReport,
    tier2: Tier2SuiteReport,
    tier3: Tier3SuiteReport,
) -> M1SignoffReport {
    let mut criteria = BTreeMap::new();
    criteria.insert("E1".into(), eval_e1(&tier3));
    criteria.insert("E2".into(), eval_e2(&tier2));
    criteria.insert("E3".into(), eval_e3(&tier2));
    criteria.insert("E4".into(), eval_e4(&tier1, &tier2, &tier3));
    criteria.insert("E5".into(), eval_e5(&tier1, &tier3));
    criteria.insert("E6".into(), eval_e6(&tier1));
    criteria.insert("E7".into(), eval_e7(&tier3));
    criteria.insert("E8".into(), eval_e8(&tier3));

    let ok = tier1.ok && tier2.ok && tier3.ok && criteria.values().all(|c| c.passed);
    M1SignoffReport {
        ok,
        criteria,
        tier1,
        tier2,
        tier3,
    }
}

fn eval_e1(tier3: &Tier3SuiteReport) -> CriterionSignoff {
    let h = &tier3.happy_report;
    let passed = h.ok
        && h.e1_uid == Some(tier3.expected_e1_uid)
        && h.e1_run_output.as_deref() == Some("E1_NATIVE_RUST_OK")
        && h.e1_elf_interp.as_deref() == Some("/lib64/ld-linux-x86-64.so.2")
        && h.e1_no_nix_store;
    CriterionSignoff {
        passed,
        summary: format!(
            "offline stock rustup uid={:?} (expected {}) output={:?} interp={:?} no_nix_store={}",
            h.e1_uid, tier3.expected_e1_uid, h.e1_run_output, h.e1_elf_interp, h.e1_no_nix_store
        ),
    }
}

fn eval_e2(tier2: &Tier2SuiteReport) -> CriterionSignoff {
    let e2 = &tier2.e2;
    let passed = e2.passed
        && e2.p95_ms < e2.p95_budget_ms
        && e2.distinct_config_digests == 30
        && e2.guest_delta.pacman_invocations == 0
        && e2.guest_delta.cargo_invocations == 0
        && e2.host_delta.host_pacman_invocations == 0
        && e2.host_delta.host_cargo_invocations == 0;
    CriterionSignoff {
        passed,
        summary: e2.detail.clone(),
    }
}

fn eval_e3(tier2: &Tier2SuiteReport) -> CriterionSignoff {
    let e3 = &tier2.e3;
    let neg_total = e3.negative_cases.len();
    let neg_pass = e3.negative_cases.iter().filter(|c| c.passed).count();
    let passed = e3.passed
        && e3.base_digest_unchanged
        && e3.config_digest_unchanged
        && e3.apps_digest_changed
        && e3.guest_delta.pacman_invocations == 0
        && e3.guest_delta.cargo_invocations == 1
        && neg_total >= 3
        && neg_pass == neg_total;
    CriterionSignoff {
        passed,
        summary: format!(
            "app-only edit: base_reused={} config_reused={} apps_rebuilt={} pacman={} cargo={} negatives={neg_pass}/{neg_total}",
            e3.base_digest_unchanged,
            e3.config_digest_unchanged,
            e3.apps_digest_changed,
            e3.guest_delta.pacman_invocations,
            e3.guest_delta.cargo_invocations
        ),
    }
}

fn eval_e4(
    tier1: &Tier1SuiteReport,
    tier2: &Tier2SuiteReport,
    tier3: &Tier3SuiteReport,
) -> CriterionSignoff {
    let (t1_pass, t1_total) = count_tier1_group(tier1, "E4");
    let t3_ok = tier3
        .cases
        .iter()
        .any(|c| c.name == "e4-tier3-provenance-independence" && c.passed);
    let base_match = tier2.base_erofs_verity_digest == tier3.base_erofs_verity_digest
        && tier2.base_abi_id == tier3.base_abi_id;
    let apps_match = tier2.baseline_apps_erofs_verity_digest == tier3.apps_erofs_verity_digest;
    let config_match =
        tier2.baseline_config_erofs_verity_digest == tier3.config_erofs_verity_digest;
    let cross_tier_match = base_match && apps_match && config_match;
    CriterionSignoff {
        passed: t1_total > 0 && t1_pass == t1_total && t3_ok && cross_tier_match,
        summary: format!(
            "tier1={t1_pass}/{t1_total} tier3_prod_provenance={t3_ok} cross_tier_clean_builds(base={base_match},apps={apps_match},config={config_match})"
        ),
    }
}

fn eval_e5(tier1: &Tier1SuiteReport, tier3: &Tier3SuiteReport) -> CriterionSignoff {
    let (t1_pass, t1_total) = count_tier1_group(tier1, "E5");
    let live_exact = tier3.happy_report.boot_json.as_ref().is_some_and(|bj| {
        bj.format == 1
            && bj
                .runners
                .iter()
                .map(String::as_str)
                .eq(EXPECTED_SIX_RUNNERS.iter().copied())
    });
    CriterionSignoff {
        passed: t1_total > 0
            && t1_pass == t1_total
            && tier3.happy_report.boot_json_runners == EXPECTED_SIX_RUNNERS.len()
            && live_exact,
        summary: format!(
            "tier1={t1_pass}/{t1_total} live_boot_json_canonical_6={live_exact} (count={})",
            tier3.happy_report.boot_json_runners
        ),
    }
}

fn eval_e6(tier1: &Tier1SuiteReport) -> CriterionSignoff {
    let (t1_pass, t1_total) = count_tier1_group(tier1, "E6");
    CriterionSignoff {
        passed: t1_total > 0 && t1_pass == t1_total,
        summary: format!("layered negatives={t1_pass}/{t1_total}"),
    }
}

fn eval_e7(tier3: &Tier3SuiteReport) -> CriterionSignoff {
    let e7_cases: Vec<_> = tier3
        .cases
        .iter()
        .filter(|c| c.name.starts_with("e7-"))
        .collect();
    let pass = e7_cases.iter().filter(|c| c.passed).count();
    let total = e7_cases.len();
    // 8 manifest/signature/replay/ABI cases + 16 3-product storage/verity cases = 24.
    CriterionSignoff {
        passed: total == 24 && pass == total,
        summary: format!("9-class 3-product tamper suite={pass}/{total}"),
    }
}

fn eval_e8(tier3: &Tier3SuiteReport) -> CriterionSignoff {
    let h = &tier3.happy_report;
    let passed = tier3
        .cases
        .iter()
        .any(|c| c.name == "cold-boot-3products-and-e1" && c.passed)
        && h.pid1_comm.as_deref() == Some("systemd")
        && h.probe_service_active
        && h.probe_exec_confined
        && h.health_probe_ok;
    CriterionSignoff {
        passed,
        summary: format!(
            "cold-boot systemd pid1={:?} probe_active={} confined={} accounts={} health={}",
            h.pid1_comm,
            h.probe_service_active,
            h.probe_exec_confined,
            h.verified_accounts_count,
            h.health_probe_ok
        ),
    }
}

fn count_tier1_group(report: &Tier1SuiteReport, group: &str) -> (usize, usize) {
    let matching: Vec<_> = report
        .cases
        .iter()
        .filter(|c| c.criterion == group)
        .collect();
    let passed = matching.iter().filter(|c| c.passed).count();
    (passed, matching.len())
}
