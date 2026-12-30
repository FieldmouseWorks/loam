use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use loam::classify::{TransitionClass, plan_against_seed, plan_between_configs, plan_initial};
use loam::diag::{Diagnostic, redact_secrets_in_text};
use loam::linker::compile_manifest_file;
use loam::lock::SpikeLock;
use loam::render::render_config;
use loam::scratch::MANDATED_SCRATCH_ROOT;
use loam::seed_lock::SeedLock;
use loam::spike0::run_spike0;
use loam::tier1::run_tier1_compiler_suite;
use loam::tier3::run_tier3_boot_suite;
use loam_core::seed::{TrustExpectation, sha256_hex, verify_seed};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => run_check(&args[1..]),
        Some("plan") => run_plan(&args[1..]),
        Some("fetch-lock") => run_fetch_lock(&args[1..]),
        Some("test") => run_test(&args[1..]),
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn print_usage() {
    eprintln!(
        "usage:\n  loam check <manifest.toml> [--json]\n  loam plan <manifest.toml> [--against <seed.json> --pubkey <ed25519.pub>] [--against-manifest <old.toml>] [--json]\n  loam fetch-lock <lock.toml> [--cache <dir>] [--json]\n  loam test [manifest.toml] --tier compiler|spike0|boot [--lock <lock.toml>] [--manifest <host.toml>] [--scratch <dir>] [--json]"
    );
}

fn run_check(args: &[String]) -> ExitCode {
    let mut json_mode = false;
    let mut path: Option<PathBuf> = None;

    for arg in args {
        if arg == "--json" {
            json_mode = true;
        } else if path.is_none() && !arg.starts_with("--") {
            path = Some(PathBuf::from(arg));
        } else {
            eprintln!("unexpected argument: {arg}");
            return ExitCode::from(2);
        }
    }

    let Some(path) = path else {
        print_usage();
        return ExitCode::from(2);
    };

    match compile_manifest_file(&path) {
        Ok(linked) => {
            let rendered = match render_config(&linked) {
                Ok(r) => r,
                Err(err) => {
                    emit_error(json_mode, "E_RENDER", &format!("{err:#}"));
                    return ExitCode::FAILURE;
                }
            };
            if json_mode {
                let out = serde_json::json!({
                    "ok": true,
                    "host": linked.host_name,
                    "target": linked.target,
                    "runners": linked.boot_blockers.len(),
                    "boot_blockers": linked.boot_blockers,
                    "health_probes": linked.health_probes.len(),
                    "config_tree_sha256": rendered.config_tree_sha256,
                    "config_erofs_verity_digest": rendered.config_erofs_verity_digest,
                    "boot_critical_digest": rendered.boot_critical_digest,
                    "state_digest": rendered.state_digest,
                    "diagnostics": [],
                });
                println!("{out}");
            } else {
                println!(
                    "ok: host={} target={} runners={} config_tree={} boot_critical={}",
                    linked.host_name,
                    linked.target,
                    linked.boot_blockers.len(),
                    rendered.config_tree_sha256,
                    rendered.boot_critical_digest
                );
            }
            ExitCode::SUCCESS
        }
        Err(diags) => {
            emit_diagnostics(json_mode, &diags);
            ExitCode::FAILURE
        }
    }
}

struct PlanArgs {
    json_mode: bool,
    manifest_path: PathBuf,
    against_seed: Option<PathBuf>,
    pubkey_path: Option<PathBuf>,
    against_manifest: Option<PathBuf>,
}

fn parse_plan_args(args: &[String]) -> Result<PlanArgs, ExitCode> {
    let mut json_mode = false;
    let mut manifest_path: Option<PathBuf> = None;
    let mut against_seed: Option<PathBuf> = None;
    let mut pubkey_path: Option<PathBuf> = None;
    let mut against_manifest: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--against" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("--against requires a seed.json path");
                    return Err(ExitCode::from(2));
                };
                against_seed = Some(PathBuf::from(p));
            }
            "--pubkey" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("--pubkey requires a 32-byte Ed25519 public key file path");
                    return Err(ExitCode::from(2));
                };
                pubkey_path = Some(PathBuf::from(p));
            }
            "--against-manifest" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("--against-manifest requires a manifest path");
                    return Err(ExitCode::from(2));
                };
                against_manifest = Some(PathBuf::from(p));
            }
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

    Ok(PlanArgs {
        json_mode,
        manifest_path,
        against_seed,
        pubkey_path,
        against_manifest,
    })
}

fn compile_and_render_for_cli(
    path: &Path,
    json_mode: bool,
) -> Result<loam::render::RenderedConfig, ExitCode> {
    let linked = match compile_manifest_file(path) {
        Ok(l) => l,
        Err(diags) => {
            emit_diagnostics(json_mode, &diags);
            return Err(ExitCode::FAILURE);
        }
    };
    match render_config(&linked) {
        Ok(r) => Ok(r),
        Err(err) => {
            emit_error(json_mode, "E_RENDER", &format!("{err:#}"));
            Err(ExitCode::FAILURE)
        }
    }
}

fn run_plan(args: &[String]) -> ExitCode {
    let parsed = match parse_plan_args(args) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let json_mode = parsed.json_mode;

    let cand_rendered = match compile_and_render_for_cli(&parsed.manifest_path, json_mode) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let prev_rendered = match &parsed.against_manifest {
        Some(prev_path) => match compile_and_render_for_cli(prev_path, json_mode) {
            Ok(r) => Some(r),
            Err(code) => return code,
        },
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
        let prev_seed = match load_and_verify_seed(
            prev_seed_path,
            pubkey_path,
            &cand_rendered.host_name,
            &cand_rendered.target,
            json_mode,
        ) {
            Ok(s) => s,
            Err(code) => return code,
        };
        plan_against_seed(
            &prev_seed,
            &cand_rendered,
            prev_rendered.as_ref(),
            None,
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

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report).expect("json"));
    } else {
        println!(
            "plan: host={} classification={:?} reused={:?} rebuilt={:?} restarts={:?}",
            report.host,
            report.classification,
            report.reused_products,
            report.rebuilt_products,
            report.restart_units
        );
        for reason in &report.reasons {
            println!(
                "  reason[{}]: {} — {}",
                reason.product, reason.field, reason.detail
            );
        }
    }

    match report.classification {
        TransitionClass::Rejected | TransitionClass::MigrationRequired => ExitCode::FAILURE,
        _ => ExitCode::SUCCESS,
    }
}

fn run_fetch_lock(args: &[String]) -> ExitCode {
    let mut json_mode = false;
    let mut lock_path: Option<PathBuf> = None;
    let mut cache_dir = PathBuf::from(MANDATED_SCRATCH_ROOT).join("cache");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--cache" => {
                i += 1;
                let Some(dir) = args.get(i) else {
                    eprintln!("--cache requires a directory argument");
                    return ExitCode::from(2);
                };
                cache_dir = PathBuf::from(dir);
            }
            other if lock_path.is_none() && !other.starts_with("--") => {
                lock_path = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("unexpected argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(lock_path) = lock_path else {
        print_usage();
        return ExitCode::from(2);
    };

    let res = std::fs::read_to_string(&lock_path)
        .map_err(anyhow::Error::from)
        .and_then(|text| {
            if text.contains("[builder]") {
                let (lock, sha, lock_dir) = SeedLock::from_file(&lock_path)?;
                lock.fetch_to_cache(&cache_dir, &lock_dir, sha)
            } else {
                let (lock, sha) = SpikeLock::from_file(&lock_path)?;
                lock.fetch_to_cache(&cache_dir, sha)
            }
        });
    match res {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string(&report).expect("json"));
            } else {
                println!(
                    "ok: cache={} downloaded={} verified={} lock_sha256={}",
                    report.cache_dir, report.downloaded, report.verified, report.lock_sha256
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            emit_error(json_mode, "E_FETCH_LOCK", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

fn run_test(args: &[String]) -> ExitCode {
    let mut json_mode = false;
    let mut tier: Option<String> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut manifest_path = PathBuf::from("fixtures/m1-host.toml");
    let mut scratch_dir = PathBuf::from(MANDATED_SCRATCH_ROOT);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--tier" => {
                i += 1;
                tier = args.get(i).cloned();
            }
            "--lock" => {
                i += 1;
                lock_path = args.get(i).map(PathBuf::from);
            }
            "--manifest" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    manifest_path = PathBuf::from(m);
                }
            }
            "--scratch" => {
                i += 1;
                let Some(dir) = args.get(i) else {
                    eprintln!("--scratch requires a directory argument");
                    return ExitCode::from(2);
                };
                scratch_dir = PathBuf::from(dir);
            }
            other if !other.starts_with("--") => {
                manifest_path = PathBuf::from(other);
            }
            other => {
                eprintln!("unexpected argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    match tier.as_deref() {
        Some("compiler") => run_test_compiler(&manifest_path, json_mode),
        Some("spike0") => {
            let Some(lock_path) = lock_path else {
                eprintln!("--lock <lock.toml> is required for `--tier spike0`");
                return ExitCode::from(2);
            };
            run_test_spike0(&lock_path, &scratch_dir, json_mode)
        }
        Some("boot") => {
            let Some(lock_path) = lock_path else {
                eprintln!("--lock <lock.toml> is required for `--tier boot`");
                return ExitCode::from(2);
            };
            run_test_boot(&manifest_path, &lock_path, &scratch_dir, json_mode)
        }
        _ => {
            eprintln!("unsupported or missing --tier (supported: compiler, spike0, boot)");
            ExitCode::from(2)
        }
    }
}

fn run_test_compiler(manifest_path: &Path, json_mode: bool) -> ExitCode {
    match run_tier1_compiler_suite(manifest_path) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "tier1-compiler: ok={} cases={}/{}",
                    report.ok, report.passed_count, report.total_count
                );
                for c in &report.cases {
                    println!(
                        "  [{}] [{}|{}] {}: {}",
                        if c.passed { "PASS" } else { "FAIL" },
                        c.criterion,
                        c.layer,
                        c.id,
                        c.detail
                    );
                }
            }
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            emit_error(json_mode, "E_TIER1", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

fn run_test_spike0(lock_path: &Path, scratch_dir: &Path, json_mode: bool) -> ExitCode {
    match run_spike0(lock_path, scratch_dir) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "spike0: ok={} kernel={} cases={}/{}",
                    report.ok,
                    report.kernel_release,
                    report.cases.iter().filter(|c| c.passed).count(),
                    report.cases.len()
                );
                for case in &report.cases {
                    println!(
                        "  [{}] {} (phase={:?}, errno={:?})",
                        if case.passed { "PASS" } else { "FAIL" },
                        case.name,
                        case.failed_phase,
                        case.errno
                    );
                }
            }
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            emit_error(json_mode, "E_SPIKE0", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

fn run_test_boot(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    json_mode: bool,
) -> ExitCode {
    match run_tier3_boot_suite(manifest_path, lock_path, scratch_dir) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "tier3-boot: ok={} seed={} cases={}/{}",
                    report.ok,
                    report.seed_sha256,
                    report.cases.iter().filter(|c| c.passed).count(),
                    report.cases.len()
                );
                for case in &report.cases {
                    println!(
                        "  [{}] {} (phase={:?}, kind={:?})",
                        if case.passed { "PASS" } else { "FAIL" },
                        case.name,
                        case.failed_phase,
                        case.error_kind
                    );
                }
            }
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            emit_error(json_mode, "E_TIER3", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

fn emit_diagnostics(json_mode: bool, diags: &[Diagnostic]) {
    if json_mode {
        let out = serde_json::json!({
            "ok": false,
            "diagnostics": diags,
        });
        println!("{}", serde_json::to_string_pretty(&out).expect("json"));
    } else {
        for d in diags {
            eprintln!("error[{}]: {}", d.code, d.message);
            for sp in &d.spans {
                let owner = sp.owner.as_deref().unwrap_or("-");
                let label = sp.label.as_deref().unwrap_or("");
                eprintln!(
                    "  --> {}:{}:{} (owner={owner}) {label}",
                    sp.file, sp.line, sp.col
                );
            }
        }
    }
}

fn load_and_verify_seed(
    seed_path: &Path,
    pubkey_path: &Path,
    expected_host: &str,
    expected_target: &str,
    json_mode: bool,
) -> Result<loam_core::seed::SeedManifest, ExitCode> {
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
    let pubkey: [u8; 32] = match pubkey_raw.try_into() {
        Ok(arr) => arr,
        Err(_) => {
            emit_error(
                json_mode,
                "E_UNTRUSTED_SEED",
                &format!(
                    "pubkey {} must be 32 raw Ed25519 bytes",
                    pubkey_path.display()
                ),
            );
            return Err(ExitCode::FAILURE);
        }
    };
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
    match verify_seed(&seed_bytes, &digest, &pubkey, &expect, None) {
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

fn emit_error(json_mode: bool, code: &str, message: &str) {
    let safe_msg = redact_secrets_in_text(message);
    if json_mode {
        let out = serde_json::json!({
            "ok": false,
            "diagnostics": [{ "code": code, "severity": "error", "message": safe_msg }],
        });
        println!("{out}");
    } else {
        eprintln!("error[{code}]: {safe_msg}");
    }
}
