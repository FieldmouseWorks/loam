use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::diag::{Diagnostic, Span};
use crate::ir::{Capability, Contribution, HostFacts, OwnedCapability};
use crate::linker::{
    compile_manifest_str_in_dir, compile_manifest_with_order_in_dir, decode_and_declare_in_dir,
    link_contributions, manifest_fixture_dir,
};
use crate::registry::STATIC_MODULES;
use crate::render::{render_config, render_config_erofs};
use crate::tier1_e6::{
    run_e6_decoder_cases, run_e6_ir_cases, run_e6_linker_cases, run_e6_postlink_cases,
};
use crate::tier1_plan::run_classifier_cases;

#[derive(Clone, Copy)]
pub(crate) struct Tier1Manifest<'a> {
    pub file: &'a str,
    pub src: &'a str,
    pub dir: &'a Path,
}

pub const EXPECTED_SIX_RUNNERS: &[&str] = &[
    "career-actions-runner.service",
    "host-actions-runner.service",
    "lok-actions-runner-2.service",
    "lok-actions-runner-light.service",
    "lok-actions-runner.service",
    "miracraft-actions-runner.service",
];

#[derive(Debug, Clone, Serialize)]
pub struct Tier1CaseOutcome {
    pub id: String,
    pub criterion: &'static str,
    pub layer: &'static str,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tier1SuiteReport {
    pub ok: bool,
    pub manifest: String,
    pub passed_count: usize,
    pub total_count: usize,
    pub cases: Vec<Tier1CaseOutcome>,
}

pub fn run_tier1_compiler_suite(manifest_path: &Path) -> Result<Tier1SuiteReport> {
    let manifest_file = manifest_path.display().to_string();
    let manifest_src = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("reading manifest {}", manifest_path.display()))?;
    let manifest_dir = manifest_fixture_dir(manifest_path);
    let m = Tier1Manifest {
        file: &manifest_file,
        src: &manifest_src,
        dir: &manifest_dir,
    };

    let mut cases = Vec::new();
    run_e4_cases(m, &mut cases);
    run_e5_cases(m, &mut cases);
    run_e6_decoder_cases(&manifest_dir, &mut cases);
    run_e6_ir_cases(m, &mut cases);
    run_e6_linker_cases(m, &mut cases);
    run_e6_postlink_cases(m, &mut cases);
    run_classifier_cases(m, &mut cases);

    let passed_count = cases.iter().filter(|c| c.passed).count();
    let total_count = cases.len();
    Ok(Tier1SuiteReport {
        ok: passed_count == total_count,
        manifest: manifest_file,
        passed_count,
        total_count,
        cases,
    })
}

fn run_e4_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    push_result(
        cases,
        "e4-provenance-independence",
        "E4",
        "compiler",
        check_e4_provenance_independence(m),
    );
    push_result(
        cases,
        "e4-clean-rerender-determinism",
        "E4",
        "renderer",
        check_e4_clean_rerender(m),
    );
    push_result(
        cases,
        "e4-module-order-independence",
        "E4",
        "linker",
        check_e4_module_permutations(m),
    );
}

fn check_e4_provenance_independence(m: Tier1Manifest<'_>) -> Result<String, String> {
    // Tier 1 honestly verifies the real production compiler + config EROFS
    // renderer (real base/apps/config 3-product assembly is verified by Tier 3
    // `e4-tier3-provenance-independence` in KVM, S3).
    let src1 = format!("# unrelated doc comment rev 1\n{}", m.src);
    let l1 = compile_manifest_str_in_dir(m.file, &src1, m.dir).map_err(|d| format!("{d:?}"))?;
    let r1 = render_config(&l1).map_err(|e| format!("{e:#}"))?;
    let (erofs1, verity1) = render_config_erofs(&r1.files).map_err(|e| format!("{e:#}"))?;

    let src2 = format!("# unrelated doc comment rev 2 with extra prose\n{}", m.src);
    let l2 = compile_manifest_str_in_dir(m.file, &src2, m.dir).map_err(|d| format!("{d:?}"))?;
    let r2 = render_config(&l2).map_err(|e| format!("{e:#}"))?;
    let (erofs2, verity2) = render_config_erofs(&r2.files).map_err(|e| format!("{e:#}"))?;

    if r1 != r2 || erofs1 != erofs2 || verity1 != verity2 {
        return Err("unrelated doc edits changed rendered config EROFS or state digests".into());
    }
    if verity1 != r1.config_erofs_verity_digest {
        return Err("render_config_erofs digest disagreed with RenderedConfig".into());
    }
    Ok(format!(
        "real config EROFS ({} bytes, {}), boot_critical, state, and input digests invariant across unrelated doc edits (3-product KVM assembly verified in Tier 3)",
        erofs1.len(),
        verity1
    ))
}

fn check_e4_clean_rerender(m: Tier1Manifest<'_>) -> Result<String, String> {
    let l1 = compile_manifest_str_in_dir(m.file, m.src, m.dir).map_err(|d| format!("{d:?}"))?;
    let r1 = render_config(&l1).map_err(|e| format!("{e:#}"))?;
    let (erofs1, digest1) = render_config_erofs(&r1.files).map_err(|e| format!("{e:#}"))?;

    let l2 = compile_manifest_str_in_dir(m.file, m.src, m.dir).map_err(|d| format!("{d:?}"))?;
    let r2 = render_config(&l2).map_err(|e| format!("{e:#}"))?;
    let (erofs2, digest2) = render_config_erofs(&r2.files).map_err(|e| format!("{e:#}"))?;

    if r1 != r2 || erofs1 != erofs2 || digest1 != digest2 {
        return Err("clean re-render produced differing EROFS image or fsverity digest".into());
    }
    if erofs1.len() < 4096 || erofs1[1024..1028] != 0xe0f5_e1e2_u32.to_le_bytes() {
        return Err("rendered EROFS image missing valid EROFS superblock magic".into());
    }
    Ok(format!(
        "config EROFS deterministic ({} bytes, {}, {} files)",
        erofs1.len(),
        digest1,
        r1.files.len()
    ))
}

fn check_e4_module_permutations(m: Tier1Manifest<'_>) -> Result<String, String> {
    let baseline_linked =
        compile_manifest_str_in_dir(m.file, m.src, m.dir).map_err(|d| format!("{d:?}"))?;
    let baseline_rendered = render_config(&baseline_linked).map_err(|e| format!("{e:#}"))?;
    let perms = all_permutations(STATIC_MODULES.len());
    for perm in &perms {
        let linked = compile_manifest_with_order_in_dir(m.file, m.src, perm, m.dir)
            .map_err(|d| format!("perm {perm:?} failed: {d:?}"))?;
        let rendered = render_config(&linked).map_err(|e| format!("{e:#}"))?;
        if linked != baseline_linked || rendered != baseline_rendered {
            return Err(format!("permutation {perm:?} diverged from baseline"));
        }
    }
    Ok(format!(
        "all {} module declaration permutations produced identical IR & EROFS verity digest",
        perms.len()
    ))
}

fn run_e5_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    let pos = (|| -> Result<String, String> {
        let linked =
            compile_manifest_str_in_dir(m.file, m.src, m.dir).map_err(|d| format!("{d:?}"))?;
        let rendered = render_config(&linked).map_err(|e| format!("{e:#}"))?;
        let boot_file = rendered
            .files
            .get("boot.json")
            .ok_or_else(|| "missing boot.json".to_string())?;
        let parsed: serde_json::Value =
            serde_json::from_slice(&boot_file.content).map_err(|e| e.to_string())?;
        let actual: Vec<String> = parsed["runners"]
            .as_array()
            .ok_or_else(|| "boot.json missing runners array".to_string())?
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect();
        let expected: Vec<String> = EXPECTED_SIX_RUNNERS.iter().map(|s| (*s).into()).collect();
        if actual != expected {
            return Err(format!("expected {expected:?}, got {actual:?}"));
        }
        Ok("boot.json matches exact 6 canonical runner service IDs".into())
    })();
    push_result(cases, "e5-positive-6-runners", "E5", "linker", pos);

    // E5 negative (a): runner missing its BootBlocker capability (S12: >=2 spans, S13: no panic).
    let missing_res = run_e5_missing_blocker_case(m);
    push_result(
        cases,
        "e5-neg-missing-boot-blocker",
        "E5",
        "linker",
        missing_res,
    );

    // E5 negative (b): duplicate BootBlocker for one runner (>=2 spans).
    let neg_dup = run_linker_mutation(m, |contribs| {
        let mut extra = Contribution::new("rogue_runner_module");
        extra.provides.push(OwnedCapability {
            owner: "rogue_runner_module".into(),
            span: synthetic_span("rogue_runner_module", 42),
            capability: Capability::BootBlockerRunnerWorker {
                unit: "host-actions-runner.service".into(),
                runner_name: "host-actions-runner".into(),
            },
        });
        contribs.push(extra);
    });
    push_result(
        cases,
        "e5-neg-duplicate-boot-blocker",
        "E5",
        "linker",
        expect_diag(neg_dup, "E_BOOT_BLOCKER_DUPLICATE", 2),
    );

    // E5 negative (c): orphaned BootBlocker naming nonexistent runner (S12: >=2 spans).
    let neg_orphan = run_linker_mutation(m, |contribs| {
        let mut extra = Contribution::new("orphan_blocker_module");
        extra.provides.push(OwnedCapability {
            owner: "orphan_blocker_module".into(),
            span: synthetic_span("orphan_blocker_module", 77),
            capability: Capability::BootBlockerRunnerWorker {
                unit: "ghost-actions-runner.service".into(),
                runner_name: "ghost-actions-runner".into(),
            },
        });
        contribs.push(extra);
    });
    push_result(
        cases,
        "e5-neg-orphan-boot-blocker",
        "E5",
        "linker",
        expect_diag(neg_orphan, "E_BOOT_BLOCKER_ORPHAN", 2),
    );
}

fn run_e5_missing_blocker_case(m: Tier1Manifest<'_>) -> Result<String, String> {
    let (manifest, source_map, mut contribs) = decode_and_declare_in_dir(m.file, m.src, m.dir)
        .map_err(|d| format!("decode/declare failed: {d:?}"))?;
    let mut removed = false;
    for c in &mut contribs {
        if c.owner == "runners"
            && let Some(idx) = c
                .provides
                .iter()
                .position(|p| matches!(p.capability, Capability::BootBlockerRunnerWorker { .. }))
        {
            c.provides.remove(idx);
            removed = true;
            break;
        }
    }
    if !removed {
        return Err("manifest declares no runner BootBlocker capability to remove".into());
    }
    let facts = HostFacts {
        manifest: &manifest,
        source_map: &source_map,
        fixture_dir: m.dir,
    };
    expect_diag(
        link_contributions(&facts, contribs),
        "E_BOOT_BLOCKER_MISSING",
        2,
    )
}

pub(crate) fn run_linker_mutation<F>(
    m: Tier1Manifest<'_>,
    mutate: F,
) -> std::result::Result<crate::ir::LinkedHost, Vec<Diagnostic>>
where
    F: FnOnce(&mut Vec<Contribution>),
{
    let (manifest, source_map, mut contribs) = decode_and_declare_in_dir(m.file, m.src, m.dir)?;
    mutate(&mut contribs);
    let facts = HostFacts {
        manifest: &manifest,
        source_map: &source_map,
        fixture_dir: m.dir,
    };
    link_contributions(&facts, contribs)
}

pub(crate) fn expect_diag(
    res: std::result::Result<crate::ir::LinkedHost, Vec<Diagnostic>>,
    expected_code: &str,
    min_spans: usize,
) -> Result<String, String> {
    match res {
        Ok(_) => Err(format!(
            "expected {expected_code}, but compilation succeeded"
        )),
        Err(diags) => {
            if let Some(d) = diags.iter().find(|d| d.code == expected_code) {
                if d.spans.len() < min_spans {
                    return Err(format!(
                        "{expected_code} had {} spans, expected >= {min_spans}",
                        d.spans.len()
                    ));
                }
                Ok(format!(
                    "{expected_code} ({} span(s)): {}",
                    d.spans.len(),
                    d.message
                ))
            } else {
                let codes: Vec<&str> = diags.iter().map(|d| d.code.as_str()).collect();
                Err(format!("expected {expected_code}, got codes {codes:?}"))
            }
        }
    }
}

pub(crate) fn synthetic_span(owner: &str, line: usize) -> Span {
    Span {
        file: "<synthetic>".into(),
        line,
        col: 1,
        owner: Some(owner.into()),
        label: Some("injected".into()),
    }
}

pub(crate) fn push_result(
    cases: &mut Vec<Tier1CaseOutcome>,
    id: &str,
    criterion: &'static str,
    layer: &'static str,
    res: Result<String, String>,
) {
    let (passed, detail) = match res {
        Ok(msg) => (true, msg),
        Err(msg) => (false, msg),
    };
    cases.push(Tier1CaseOutcome {
        id: id.into(),
        criterion,
        layer,
        passed,
        detail,
    });
}

fn all_permutations(n: usize) -> Vec<Vec<usize>> {
    let mut current: Vec<usize> = (0..n).collect();
    let mut out = Vec::new();
    permute_rec(&mut current, 0, &mut out);
    out
}

fn permute_rec(arr: &mut [usize], start: usize, out: &mut Vec<Vec<usize>>) {
    if start == arr.len() {
        out.push(arr.to_vec());
        return;
    }
    for i in start..arr.len() {
        arr.swap(start, i);
        permute_rec(arr, start + 1, out);
        arr.swap(start, i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier1_e4_e5_e6_compiler_suite_passes() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/m1-host.toml");
        let report = run_tier1_compiler_suite(&manifest).expect("tier1 suite executes");
        let failures: Vec<&Tier1CaseOutcome> = report.cases.iter().filter(|c| !c.passed).collect();
        assert!(
            report.ok,
            "Tier 1 compiler suite failed ({}/{} passed): {failures:#?}",
            report.passed_count, report.total_count
        );
        assert!(report.total_count >= 35);
    }

    #[test]
    fn tier1_handles_zero_runner_manifest_without_panicking() {
        let minimal = r#"
schema = 1
[host]
name = "minimal"
target = "x86_64-linux-gnu"
timezone = "UTC"
machine_id = "0123456789abcdef0123456789abcdef"
[base]
distribution = "arch"
kernel_package = "linux-lts"
vendor_units_baseline = "vendor-units.lock.toml"
packages = ["base", "linux-lts", "systemd", "git"]
[deploy]
confirm_seconds = 600
[accounts.groups]
dev = 1001
[accounts.users]
dev = { uid = 1001, gid = 1001, home = "/home/dev", shell = "/bin/bash", login = true }
"#;
        let dir = crate::linker::default_fixtures_dir();
        let res = run_e5_missing_blocker_case(Tier1Manifest {
            file: "minimal.toml",
            src: minimal,
            dir: &dir,
        });
        assert!(res.is_err());
    }
}
