use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use loam::lock::SpikeLock;
use loam::schema::HostManifest;
use loam::scratch::MANDATED_SCRATCH_ROOT;
use loam::seed_lock::SeedLock;
use loam::spike0::run_spike0;
use loam::tier3::run_tier3_boot_suite;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => run_check(&args[1..]),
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
        "usage:\n  loam check <manifest.toml> [--json]\n  loam fetch-lock <lock.toml> [--cache <dir>] [--json]\n  loam test --tier spike0|boot --lock <lock.toml> [--manifest <host.toml>] [--scratch <dir>] [--json]"
    );
}

fn run_check(args: &[String]) -> ExitCode {
    let mut json_mode = false;
    let mut path: Option<PathBuf> = None;

    for arg in args {
        if arg == "--json" {
            json_mode = true;
        } else if path.is_none() {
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

    let manifest = match HostManifest::from_file(&path) {
        Ok(m) => m,
        Err(err) => {
            emit_error(json_mode, "E_DECODE", &err);
            return ExitCode::FAILURE;
        }
    };

    let diags = manifest.validate_basic();
    let ok = diags.is_empty();
    if json_mode {
        let out = serde_json::json!({
            "ok": ok,
            "host": manifest.host.name,
            "target": manifest.host.target,
            "runners": manifest.runners.len(),
            "diagnostics": diags,
        });
        println!("{out}");
    } else if ok {
        println!(
            "ok: host={} target={} runners={}",
            manifest.host.name,
            manifest.host.target,
            manifest.runners.len()
        );
    } else {
        for d in &diags {
            eprintln!("error[{}]: {}", d.code, d.message);
        }
    }

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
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

    let Some(lock_path) = lock_path else {
        eprintln!("--lock <lock.toml> is required for `loam test`");
        return ExitCode::from(2);
    };

    match tier.as_deref() {
        Some("spike0") => run_test_spike0(&lock_path, &scratch_dir, json_mode),
        Some("boot") => run_test_boot(&manifest_path, &lock_path, &scratch_dir, json_mode),
        _ => {
            eprintln!("unsupported or missing --tier (supported: spike0, boot)");
            ExitCode::from(2)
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

fn emit_error(json_mode: bool, code: &str, message: &str) {
    if json_mode {
        let out = serde_json::json!({
            "ok": false,
            "diagnostics": [{ "code": code, "message": message }],
        });
        println!("{out}");
    } else {
        eprintln!("error[{code}]: {message}");
    }
}
