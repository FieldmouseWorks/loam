use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use loam::build::verify_candidate_seed_and_attestation;
use loam::classify::{
    BuiltProductDigests, TransitionClass, plan_against_seed, plan_between_configs, plan_initial,
};
use loam::linker::{compile_manifest_file, manifest_fixture_dir};
use loam::render::{RenderedConfig, render_config, render_config_with_base_inputs};
use loam::seed_lock::SeedLock;
use loam::tier3::validate_lock_satisfies_base_packages;
use loam_core::seed::{TrustExpectation, sha256_hex, verify_seed};

use crate::{emit_diagnostics, emit_error, print_usage};

struct PlanArgs {
    json_mode: bool,
    manifest_path: PathBuf,
    against_seed: Option<PathBuf>,
    candidate_seed: Option<PathBuf>,
    candidate_attestation: Option<PathBuf>,
    pubkey_path: Option<PathBuf>,
    against_manifest: Option<PathBuf>,
    lock_path: Option<PathBuf>,
    workspace_dir: Option<PathBuf>,
}

fn parse_plan_args(args: &[String]) -> Result<PlanArgs, ExitCode> {
    let mut json_mode = false;
    let mut manifest_path: Option<PathBuf> = None;
    let mut against_seed: Option<PathBuf> = None;
    let mut candidate_seed: Option<PathBuf> = None;
    let mut candidate_attestation: Option<PathBuf> = None;
    let mut pubkey_path: Option<PathBuf> = None;
    let mut against_manifest: Option<PathBuf> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut workspace_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--against" => against_seed = Some(next_path_arg(args, &mut i, "--against")?),
            "--candidate-seed" => {
                candidate_seed = Some(next_path_arg(args, &mut i, "--candidate-seed")?);
            }
            "--candidate-attestation" => {
                candidate_attestation =
                    Some(next_path_arg(args, &mut i, "--candidate-attestation")?);
            }
            "--pubkey" => pubkey_path = Some(next_path_arg(args, &mut i, "--pubkey")?),
            "--against-manifest" => {
                against_manifest = Some(next_path_arg(args, &mut i, "--against-manifest")?);
            }
            "--lock" => lock_path = Some(next_path_arg(args, &mut i, "--lock")?),
            "--workspace" => workspace_dir = Some(next_path_arg(args, &mut i, "--workspace")?),
            other if manifest_path.is_none() && !other.starts_with("--") => {
                manifest_path = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("unexpected argument: {other}");
                return Err(ExitCode::from(2));
            }
        }
        i += 1;
    }

    let Some(manifest_path) = manifest_path else {
        print_usage();
        return Err(ExitCode::from(2));
    };
    if candidate_seed.is_some() && against_seed.is_none() {
        eprintln!(
            "--candidate-seed requires --against <prev-seed.json> and --pubkey <ed25519.pub>"
        );
        return Err(ExitCode::from(2));
    }
    if candidate_attestation.is_some() && candidate_seed.is_none() {
        eprintln!("--candidate-attestation requires --candidate-seed <new-seed.json>");
        return Err(ExitCode::from(2));
    }

    Ok(PlanArgs {
        json_mode,
        manifest_path,
        against_seed,
        candidate_seed,
        candidate_attestation,
        pubkey_path,
        against_manifest,
        lock_path,
        workspace_dir,
    })
}

fn next_path_arg(args: &[String], i: &mut usize, flag: &str) -> Result<PathBuf, ExitCode> {
    *i += 1;
    match args.get(*i) {
        Some(p) => Ok(PathBuf::from(p)),
        None => {
            eprintln!("{flag} requires a path argument");
            Err(ExitCode::from(2))
        }
    }
}

fn resolve_optional_build_inputs(
    parsed: &PlanArgs,
    json_mode: bool,
) -> Result<Option<(PathBuf, SeedLock)>, ExitCode> {
    if parsed.candidate_seed.is_none()
        && parsed.lock_path.is_none()
        && parsed.workspace_dir.is_none()
    {
        return Ok(None);
    }

    let lock_path = match &parsed.lock_path {
        Some(p) => p.clone(),
        None => {
            let sibling = manifest_fixture_dir(&parsed.manifest_path).join("seed.lock");
            if sibling.is_file() {
                sibling
            } else {
                emit_error(
                    json_mode,
                    "E_LOCK_REQUIRED",
                    &format!(
                        "pass --lock <seed.lock> for build-bound planning (no sibling lock found at {})",
                        sibling.display()
                    ),
                );
                return Err(ExitCode::FAILURE);
            }
        }
    };
    let (lock, _, _) = match SeedLock::from_file(&lock_path) {
        Ok(triple) => triple,
        Err(err) => {
            emit_error(
                json_mode,
                "E_LOCK",
                &format!("loading lock {}: {err:#}", lock_path.display()),
            );
            return Err(ExitCode::FAILURE);
        }
    };

    let ws_dir = match &parsed.workspace_dir {
        Some(p) => p.clone(),
        None => match detect_workspace_root() {
            Some(p) => p,
            None => {
                emit_error(
                    json_mode,
                    "E_WORKSPACE_REQUIRED",
                    "pass --workspace <dir> pointing to the loam workspace checkout for build-bound planning",
                );
                return Err(ExitCode::FAILURE);
            }
        },
    };
    Ok(Some((ws_dir, lock)))
}

fn detect_workspace_root() -> Option<PathBuf> {
    let looks_like_ws =
        |p: &Path| p.join("Cargo.toml").is_file() && p.join("crates/loam-core").is_dir();
    if let Ok(cwd) = std::env::current_dir()
        && looks_like_ws(&cwd)
    {
        return Some(cwd);
    }
    let compile_ws = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)?;
    looks_like_ws(&compile_ws).then_some(compile_ws)
}

fn compile_and_render_for_cli(
    path: &Path,
    build_inputs: Option<&(PathBuf, SeedLock)>,
    json_mode: bool,
) -> Result<RenderedConfig, ExitCode> {
    let linked = match compile_manifest_file(path) {
        Ok(l) => l,
        Err(diags) => {
            emit_diagnostics(json_mode, &diags);
            return Err(ExitCode::FAILURE);
        }
    };
    let rendered = match build_inputs {
        Some((ws, lock)) => {
            if let Err(err) = validate_lock_satisfies_base_packages(&linked, lock)
                .and_then(|()| lock.validate_workspace_apps(&linked.apps, ws))
            {
                emit_error(json_mode, "E_LOCK", &format!("{err:#}"));
                return Err(ExitCode::FAILURE);
            }
            render_config_with_base_inputs(&linked, ws, lock)
        }
        None => render_config(&linked),
    };
    match rendered {
        Ok(r) => Ok(r),
        Err(err) => {
            emit_error(json_mode, "E_RENDER", &format!("{err:#}"));
            Err(ExitCode::FAILURE)
        }
    }
}

pub(crate) fn run_plan(args: &[String]) -> ExitCode {
    let parsed = match parse_plan_args(args) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let json_mode = parsed.json_mode;
    let build_inputs = match resolve_optional_build_inputs(&parsed, json_mode) {
        Ok(bi) => bi,
        Err(code) => return code,
    };

    let cand_rendered =
        match compile_and_render_for_cli(&parsed.manifest_path, build_inputs.as_ref(), json_mode) {
            Ok(r) => r,
            Err(code) => return code,
        };
    let prev_rendered = match &parsed.against_manifest {
        Some(prev_path) => {
            match compile_and_render_for_cli(prev_path, build_inputs.as_ref(), json_mode) {
                Ok(r) => Some(r),
                Err(code) => return code,
            }
        }
        None => None,
    };

    let report = if let Some(prev_seed_path) = &parsed.against_seed {
        let Some(pubkey_path) = &parsed.pubkey_path else {
            emit_error(
                json_mode,
                "E_UNTRUSTED_SEED",
                "--pubkey <ed25519.pub> is required to authenticate --against <seed.json>",
            );
            return ExitCode::FAILURE;
        };
        let pubkey = match read_pubkey_bytes(pubkey_path, json_mode) {
            Ok(pk) => pk,
            Err(code) => return code,
        };
        let prev_seed = match load_and_verify_seed(
            prev_seed_path,
            &pubkey,
            &cand_rendered.host_name,
            &cand_rendered.target,
            json_mode,
        ) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let built_opt = match &parsed.candidate_seed {
            Some(cand_seed_path) => match load_built_digests_from_seed(
                cand_seed_path,
                parsed.candidate_attestation.as_deref(),
                &pubkey,
                &cand_rendered,
                json_mode,
            ) {
                Ok(b) => Some(b),
                Err(code) => return code,
            },
            None => None,
        };
        plan_against_seed(
            &prev_seed,
            &cand_rendered,
            prev_rendered.as_ref(),
            built_opt.as_ref(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &[],
        )
    } else if let Some(prev) = &prev_rendered {
        plan_between_configs(
            prev,
            &cand_rendered,
            &BTreeSet::new(),
            None,
            None,
            None,
            &BTreeMap::new(),
            &[],
        )
    } else {
        plan_initial(&cand_rendered)
    };

    print_plan_report(&report, json_mode);

    match report.classification {
        TransitionClass::MigrationRequired | TransitionClass::Rejected => ExitCode::FAILURE,
        _ => ExitCode::SUCCESS,
    }
}

fn print_plan_report(report: &loam::classify::PlanReport, json_mode: bool) {
    if json_mode {
        println!("{}", serde_json::to_string_pretty(report).expect("json"));
    } else {
        println!(
            "plan: host={} class={:?} reused={:?} rebuilt={:?} restart={:?} deferred={:?}",
            report.host,
            report.classification,
            report.reused_products,
            report.rebuilt_products,
            report.restart_units,
            report.deferred_next_start_units
        );
        for r in &report.reasons {
            println!("  reason: {} {} ({})", r.product, r.field, r.detail);
        }
        for v in &report.state_violations {
            println!("  state_violation[{}]: {} — {}", v.rule, v.path, v.detail);
        }
    }
}

fn load_built_digests_from_seed(
    seed_path: &Path,
    attestation_override: Option<&Path>,
    pubkey: &[u8; 32],
    cand_rendered: &RenderedConfig,
    json_mode: bool,
) -> Result<BuiltProductDigests, ExitCode> {
    let seed_bytes = match std::fs::read(seed_path) {
        Ok(b) => b,
        Err(err) => {
            emit_error(
                json_mode,
                "E_IO",
                &format!("reading candidate seed {}: {err}", seed_path.display()),
            );
            return Err(ExitCode::FAILURE);
        }
    };
    let att_path = match attestation_override {
        Some(p) => p.to_path_buf(),
        None => seed_path.with_file_name("build-attestation.json"),
    };
    let att_bytes = match std::fs::read(&att_path) {
        Ok(b) => b,
        Err(err) => {
            emit_error(
                json_mode,
                "E_VERIFY_CANDIDATE",
                &format!(
                    "reading signed candidate build attestation {}: {err}",
                    att_path.display()
                ),
            );
            return Err(ExitCode::FAILURE);
        }
    };
    match verify_candidate_seed_and_attestation(&seed_bytes, &att_bytes, pubkey, cand_rendered) {
        Ok(built) => Ok(built),
        Err(err) => {
            emit_error(json_mode, "E_VERIFY_CANDIDATE", &format!("{err:#}"));
            Err(ExitCode::FAILURE)
        }
    }
}

fn read_pubkey_bytes(pubkey_path: &Path, json_mode: bool) -> Result<[u8; 32], ExitCode> {
    let pubkey_raw = match std::fs::read(pubkey_path) {
        Ok(b) => b,
        Err(err) => {
            emit_error(
                json_mode,
                "E_IO",
                &format!("reading pubkey {}: {err}", pubkey_path.display()),
            );
            return Err(ExitCode::FAILURE);
        }
    };
    match pubkey_raw.try_into() {
        Ok(arr) => Ok(arr),
        Err(_) => {
            emit_error(
                json_mode,
                "E_UNTRUSTED_SEED",
                &format!(
                    "pubkey {} must be 32 raw Ed25519 bytes",
                    pubkey_path.display()
                ),
            );
            Err(ExitCode::FAILURE)
        }
    }
}

fn load_and_verify_seed(
    seed_path: &Path,
    pubkey: &[u8; 32],
    expected_host: &str,
    expected_target: &str,
    json_mode: bool,
) -> Result<loam_core::seed::SeedManifest, ExitCode> {
    let seed_bytes = match std::fs::read(seed_path) {
        Ok(b) => b,
        Err(err) => {
            emit_error(
                json_mode,
                "E_IO",
                &format!("reading {}: {err}", seed_path.display()),
            );
            return Err(ExitCode::FAILURE);
        }
    };
    let digest = sha256_hex(&seed_bytes);
    let expect = TrustExpectation {
        host: expected_host.to_string(),
        target: expected_target.to_string(),
    };
    match verify_seed(&seed_bytes, &digest, pubkey, &expect, None) {
        Ok(seed) => Ok(seed),
        Err(err) => {
            emit_error(
                json_mode,
                "E_VERIFY_SEED",
                &format!("{} ({}): {err}", seed_path.display(), err.kind()),
            );
            Err(ExitCode::FAILURE)
        }
    }
}
