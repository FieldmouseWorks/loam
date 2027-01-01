mod cli_install;
mod cli_plan;

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use loam::build::{BuildOptions, run_loam_build};
use loam::diag::{Diagnostic, redact_secrets_in_text};
use loam::install::{BootIdentityBuildOptions, run_build_with_boot_identity};
use loam::linker::compile_manifest_file;
use loam::lock::SpikeLock;
use loam::m1_suite::run_m1_all_tiers_suite;
use loam::m2_boot::run_m2_boot_suite;
use loam::m2_suite::run_m2_fault_suite;
use loam::render::render_config;
use loam::scratch::MANDATED_SCRATCH_ROOT;
use loam::seed_lock::SeedLock;
use loam::spike0::run_spike0;
use loam::tier1::run_tier1_compiler_suite;
use loam::tier2::run_tier2_userspace_suite;
use loam::tier3::run_tier3_boot_suite;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => run_check(&args[1..]),
        Some("plan") => cli_plan::run_plan(&args[1..]),
        Some("build") => run_build(&args[1..]),
        Some("install") => cli_install::run_install(&args[1..]),
        Some("fetch-lock") => run_fetch_lock(&args[1..]),
        Some("test") => run_test(&args[1..]),
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}

pub(crate) fn print_usage() {
    eprintln!(
        "usage:\n  loam check <manifest.toml> [--json]\n  loam plan <manifest.toml> [--against <seed.json> --pubkey <ed25519.pub> [--candidate-seed <new-seed.json> [--candidate-attestation <build-attestation.json>]]] [--against-manifest <old.toml>] [--lock <seed.lock>] [--workspace <dir>] [--json]\n  loam build <manifest.toml> --lock <seed.lock> --locked [--out <dir>] [--against <seed.json> --pubkey <ed25519.pub>] [--against-manifest <old.toml>] [--scratch <dir>] [--json]\n  loam build <manifest.toml> --lock <seed.lock> --locked --boot-identity <boot-identity.json> --out <dir> [--scratch <dir>] [--json]\n  loam install <manifest.toml> --disk-config <disk.toml> --lock <seed.lock> --disk-a <raw-a> --disk-b <raw-b> --out-dir <dir> [--disk-size-mib <N>] [--wipe] [--scratch <dir>] [--json]\n  loam fetch-lock <lock.toml> [--cache <dir>] [--json]\n  loam test [manifest.toml] --tier compiler|userspace|spike0|boot|m2-boot|m2|m3-smoke|m3-step4|m3-e3|all [--disk-config <disk.toml>] [--lock <lock.toml>] [--manifest <host.toml>] [--scratch <dir>] [--json]"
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

struct ParsedBuildArgs {
    opts: BuildOptions,
    boot_identity: Option<PathBuf>,
    json_mode: bool,
}

fn next_path_arg(args: &[String], i: &mut usize, flag: &str) -> Result<PathBuf, ExitCode> {
    *i += 1;
    let Some(p) = args.get(*i) else {
        eprintln!("{flag} requires a path");
        return Err(ExitCode::from(2));
    };
    Ok(PathBuf::from(p))
}

fn parse_build_args(args: &[String]) -> Result<ParsedBuildArgs, ExitCode> {
    let mut json_mode = false;
    let mut locked = false;
    let mut manifest_path: Option<PathBuf> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut boot_identity: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut against_seed: Option<PathBuf> = None;
    let mut against_pubkey: Option<PathBuf> = None;
    let mut against_manifest: Option<PathBuf> = None;
    let mut scratch_dir = PathBuf::from(MANDATED_SCRATCH_ROOT);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--locked" => locked = true,
            "--lock" => lock_path = Some(next_path_arg(args, &mut i, "--lock")?),
            "--boot-identity" => {
                boot_identity = Some(next_path_arg(args, &mut i, "--boot-identity")?);
            }
            "--out" => out_dir = Some(next_path_arg(args, &mut i, "--out")?),
            "--against" => against_seed = Some(next_path_arg(args, &mut i, "--against")?),
            "--pubkey" => against_pubkey = Some(next_path_arg(args, &mut i, "--pubkey")?),
            "--against-manifest" => {
                against_manifest = Some(next_path_arg(args, &mut i, "--against-manifest")?);
            }
            "--scratch" => scratch_dir = next_path_arg(args, &mut i, "--scratch")?,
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
    let Some(lock_path) = lock_path else {
        eprintln!("--lock <seed.lock> is required for `loam build`");
        return Err(ExitCode::from(2));
    };
    if !locked {
        eprintln!("--locked is required for offline reproducible `loam build`");
        return Err(ExitCode::from(2));
    }
    if boot_identity.is_some()
        && (against_seed.is_some() || against_pubkey.is_some() || against_manifest.is_some())
    {
        eprintln!(
            "--against, --pubkey, and --against-manifest cannot be combined with --boot-identity (run `loam plan` to classify transitions against a baseline)"
        );
        return Err(ExitCode::from(2));
    }

    Ok(ParsedBuildArgs {
        opts: BuildOptions {
            manifest_path,
            lock_path,
            scratch_dir,
            out_dir,
            against_seed,
            against_pubkey,
            against_manifest,
        },
        boot_identity,
        json_mode,
    })
}

fn run_build(args: &[String]) -> ExitCode {
    let parsed = match parse_build_args(args) {
        Ok(p) => p,
        Err(code) => return code,
    };
    if let Some(boot_identity_path) = parsed.boot_identity {
        let Some(out_dir) = parsed.opts.out_dir else {
            eprintln!("--out <dir> is required with --boot-identity");
            return ExitCode::from(2);
        };
        return match run_build_with_boot_identity(&BootIdentityBuildOptions {
            manifest_path: parsed.opts.manifest_path,
            boot_identity_path,
            lock_path: parsed.opts.lock_path,
            out_dir,
            scratch_dir: parsed.opts.scratch_dir,
        }) {
            Ok(report) => {
                if parsed.json_mode {
                    println!("{}", serde_json::to_string_pretty(&report).expect("json"));
                } else {
                    println!(
                        "build-boot-identity: ok={} boot_id={} seed={} out={} elapsed={:.1}ms",
                        report.ok,
                        report.boot_id,
                        report.seed_sha256,
                        report.out_dir,
                        report.elapsed_ms
                    );
                }
                if report.ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                emit_error(parsed.json_mode, "E_BUILD", &format!("{err:#}"));
                ExitCode::FAILURE
            }
        };
    }
    match run_loam_build(&parsed.opts) {
        Ok(report) => {
            if parsed.json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "build: ok={} seed={} classification={:?} cache_reused={:?} cache_rebuilt={:?} transition_reused={:?} transition_rebuilt={:?} total={:.1}ms",
                    report.ok,
                    report.seed_sha256,
                    report.classification,
                    report.cache_reused_products,
                    report.cache_rebuilt_products,
                    report.transition_reused_products,
                    report.transition_rebuilt_products,
                    report.timings_ms.total_ms
                );
            }
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            emit_error(parsed.json_mode, "E_BUILD", &format!("{err:#}"));
            ExitCode::FAILURE
        }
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

struct ParsedTestArgs {
    json_mode: bool,
    tier: Option<String>,
    lock_path: Option<PathBuf>,
    disk_config_path: PathBuf,
    manifest_path: PathBuf,
    scratch_dir: PathBuf,
}

fn parse_test_args(args: &[String]) -> Result<ParsedTestArgs, ExitCode> {
    let mut json_mode = false;
    let mut tier: Option<String> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut disk_config_path = PathBuf::from("fixtures/m3-disk.toml");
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
            "--disk-config" => disk_config_path = next_path_arg(args, &mut i, "--disk-config")?,
            "--manifest" => manifest_path = next_path_arg(args, &mut i, "--manifest")?,
            "--scratch" => scratch_dir = next_path_arg(args, &mut i, "--scratch")?,
            other if !other.starts_with("--") => manifest_path = PathBuf::from(other),
            other => {
                eprintln!("unexpected argument: {other}");
                return Err(ExitCode::from(2));
            }
        }
        i += 1;
    }
    Ok(ParsedTestArgs {
        json_mode,
        tier,
        lock_path,
        disk_config_path,
        manifest_path,
        scratch_dir,
    })
}

fn run_test(args: &[String]) -> ExitCode {
    let parsed = match parse_test_args(args) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let require_lock = |tier_name: &str| -> Result<&Path, ExitCode> {
        parsed.lock_path.as_deref().ok_or_else(|| {
            eprintln!("--lock <lock.toml> is required for `--tier {tier_name}`");
            ExitCode::from(2)
        })
    };

    match parsed.tier.as_deref() {
        Some("compiler") => run_test_compiler(&parsed.manifest_path, parsed.json_mode),
        Some("userspace") => match require_lock("userspace") {
            Ok(lock) => run_test_userspace(
                &parsed.manifest_path,
                lock,
                &parsed.scratch_dir,
                parsed.json_mode,
            ),
            Err(code) => code,
        },
        Some("spike0") => match require_lock("spike0") {
            Ok(lock) => run_test_spike0(lock, &parsed.scratch_dir, parsed.json_mode),
            Err(code) => code,
        },
        Some("boot") => match require_lock("boot") {
            Ok(lock) => run_test_boot(
                &parsed.manifest_path,
                lock,
                &parsed.scratch_dir,
                parsed.json_mode,
            ),
            Err(code) => code,
        },
        Some("all") => match require_lock("all") {
            Ok(lock) => run_test_all(
                &parsed.manifest_path,
                lock,
                &parsed.scratch_dir,
                parsed.json_mode,
            ),
            Err(code) => code,
        },
        Some("m2-boot") => match require_lock("m2-boot") {
            Ok(lock) => run_test_m2_boot(
                &parsed.manifest_path,
                lock,
                &parsed.scratch_dir,
                parsed.json_mode,
            ),
            Err(code) => code,
        },
        Some("m2") => match require_lock("m2") {
            Ok(lock) => run_test_m2(
                &parsed.manifest_path,
                lock,
                &parsed.scratch_dir,
                parsed.json_mode,
            ),
            Err(code) => code,
        },
        Some("m3-smoke") => match require_lock("m3-smoke") {
            Ok(lock) => cli_install::run_test_m3_smoke(
                &parsed.manifest_path,
                &parsed.disk_config_path,
                lock,
                &parsed.scratch_dir,
                parsed.json_mode,
            ),
            Err(code) => code,
        },
        Some("m3-step4") => match require_lock("m3-step4") {
            Ok(lock) => cli_install::run_test_m3_step4(
                &parsed.manifest_path,
                &parsed.disk_config_path,
                lock,
                &parsed.scratch_dir,
                parsed.json_mode,
            ),
            Err(code) => code,
        },
        Some("m3-e3") => match require_lock("m3-e3") {
            Ok(lock) => cli_install::run_test_m3_e3(
                &parsed.manifest_path,
                &parsed.disk_config_path,
                lock,
                &parsed.scratch_dir,
                parsed.json_mode,
            ),
            Err(code) => code,
        },
        _ => {
            eprintln!(
                "unsupported or missing --tier (supported: compiler, userspace, spike0, boot, m2-boot, m2, m3-smoke, m3-step4, m3-e3, all)"
            );
            ExitCode::from(2)
        }
    }
}

fn run_test_userspace(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    json_mode: bool,
) -> ExitCode {
    match run_tier2_userspace_suite(manifest_path, lock_path, scratch_dir) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "tier2-userspace: ok={} e2={} (median={:.1}ms p95={:.1}ms) e3={}",
                    report.ok,
                    report.e2.passed,
                    report.e2.median_ms,
                    report.e2.p95_ms,
                    report.e3.passed
                );
            }
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            emit_error(json_mode, "E_TIER2", &format!("{err:#}"));
            ExitCode::FAILURE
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

fn run_test_all(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    json_mode: bool,
) -> ExitCode {
    match run_m1_all_tiers_suite(manifest_path, lock_path, scratch_dir) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!("m1-signoff: ok={}", report.ok);
                for (id, crit) in &report.criteria {
                    println!(
                        "  [{}] {}: {}",
                        if crit.passed { "PASS" } else { "FAIL" },
                        id,
                        crit.summary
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
            emit_error(json_mode, "E_M1_SUITE", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

fn run_test_m2(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    json_mode: bool,
) -> ExitCode {
    match run_m2_fault_suite(manifest_path, lock_path, scratch_dir) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!("m2-signoff: ok={}", report.ok);
                for (id, crit) in &report.criteria {
                    println!(
                        "  [{}] {}: {}",
                        if crit.passed { "PASS" } else { "FAIL" },
                        id,
                        crit.summary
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
            emit_error(json_mode, "E_M2_SUITE", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

fn run_test_m2_boot(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    json_mode: bool,
) -> ExitCode {
    match run_m2_boot_suite(manifest_path, lock_path, scratch_dir) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "m2-boot: ok={} cases={}/{}",
                    report.ok,
                    report.cases.iter().filter(|c| c.passed).count(),
                    report.cases.len()
                );
                for case in &report.cases {
                    println!(
                        "  [{}] {}: {}",
                        if case.passed { "PASS" } else { "FAIL" },
                        case.name,
                        case.detail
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
            emit_error(json_mode, "E_M2_BOOT", &format!("{err:#}"));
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

pub(crate) fn emit_diagnostics(json_mode: bool, diags: &[Diagnostic]) {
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

pub(crate) fn emit_error(json_mode: bool, code: &str, message: &str) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_build_args_rejects_against_flags_with_boot_identity() {
        for extra in [
            vec!["--against", "/tmp/old-seed.json"],
            vec!["--pubkey", "/tmp/pub.ed25519"],
            vec!["--against-manifest", "/tmp/old.toml"],
        ] {
            let mut argv: Vec<String> = vec![
                "fixtures/m1-host.toml",
                "--lock",
                "fixtures/seed.lock",
                "--locked",
                "--boot-identity",
                "/tmp/boot-identity.json",
                "--out",
                "/tmp/out",
            ]
            .into_iter()
            .map(String::from)
            .collect();
            argv.extend(extra.into_iter().map(String::from));
            assert_eq!(parse_build_args(&argv).err(), Some(ExitCode::from(2)));
        }

        // Valid `--boot-identity` without baseline flags parses cleanly.
        let valid: Vec<String> = vec![
            "fixtures/m1-host.toml",
            "--lock",
            "fixtures/seed.lock",
            "--locked",
            "--boot-identity",
            "/tmp/boot-identity.json",
            "--out",
            "/tmp/out",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_build_args(&valid).expect("valid boot-identity args");
        assert!(parsed.boot_identity.is_some());
    }
}
