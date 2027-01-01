use std::path::{Path, PathBuf};
use std::process::ExitCode;

use loam::install::{DEFAULT_M3_DISK_SIZE_MIB, InstallOptions, run_loam_install};
use loam::m3_e3::run_m3_e3_suite;
use loam::m3_smoke::run_m3_smoke_suite;
use loam::m3_step4::run_m3_step4_suite;
use loam::scratch::MANDATED_SCRATCH_ROOT;

use crate::{emit_error, print_usage};

struct ParsedInstallArgs {
    opts: InstallOptions,
    json_mode: bool,
}

fn parse_install_args(args: &[String]) -> Result<ParsedInstallArgs, ExitCode> {
    let mut json_mode = false;
    let mut wipe = false;
    let mut manifest_path: Option<PathBuf> = None;
    let mut disk_config_path: Option<PathBuf> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut disk_a_path: Option<PathBuf> = None;
    let mut disk_b_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut disk_size_mib = DEFAULT_M3_DISK_SIZE_MIB;
    let mut scratch_dir = PathBuf::from(MANDATED_SCRATCH_ROOT);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--wipe" => wipe = true,
            "--disk-config" => {
                i += 1;
                disk_config_path = args.get(i).map(PathBuf::from);
            }
            "--lock" => {
                i += 1;
                lock_path = args.get(i).map(PathBuf::from);
            }
            "--disk-a" => {
                i += 1;
                disk_a_path = args.get(i).map(PathBuf::from);
            }
            "--disk-b" => {
                i += 1;
                disk_b_path = args.get(i).map(PathBuf::from);
            }
            "--out-dir" | "--out" => {
                i += 1;
                out_dir = args.get(i).map(PathBuf::from);
            }
            "--disk-size-mib" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("--disk-size-mib requires an integer");
                    return Err(ExitCode::from(2));
                };
                disk_size_mib = val;
            }
            "--scratch" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("--scratch requires a directory path");
                    return Err(ExitCode::from(2));
                };
                scratch_dir = PathBuf::from(p);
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

    let (
        Some(manifest_path),
        Some(disk_config_path),
        Some(lock_path),
        Some(disk_a_path),
        Some(disk_b_path),
        Some(out_dir),
    ) = (
        manifest_path,
        disk_config_path,
        lock_path,
        disk_a_path,
        disk_b_path,
        out_dir,
    )
    else {
        print_usage();
        return Err(ExitCode::from(2));
    };

    Ok(ParsedInstallArgs {
        opts: InstallOptions {
            manifest_path,
            disk_config_path,
            lock_path,
            disk_a_path,
            disk_b_path,
            out_dir,
            scratch_dir,
            wipe,
            disk_size_mib,
            enable_test_smoke_auto: false,
            run_closure_negatives: false,
        },
        json_mode,
    })
}

pub(crate) fn run_install(args: &[String]) -> ExitCode {
    let parsed = match parse_install_args(args) {
        Ok(p) => p,
        Err(code) => return code,
    };
    match run_loam_install(&parsed.opts) {
        Ok(report) => {
            if parsed.json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "install: ok={} pool={} guid={} boot_id={} backend={} esps={} elapsed={:.1}ms",
                    report.ok,
                    report.pool_name,
                    report.pool_guid,
                    report.active_boot_id,
                    report.store_backend,
                    report.esp_count,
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
            emit_error(parsed.json_mode, "E_INSTALL", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn run_test_m3_smoke(
    manifest_path: &Path,
    disk_config_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    json_mode: bool,
) -> ExitCode {
    match run_m3_smoke_suite(manifest_path, disk_config_path, lock_path, scratch_dir) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "m3-smoke: ok={} pool={} guid={} cases={}/{}",
                    report.ok,
                    report.pool_name,
                    report.pool_guid,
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
            emit_error(json_mode, "E_M3_SMOKE", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn run_test_m3_step4(
    manifest_path: &Path,
    disk_config_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    json_mode: bool,
) -> ExitCode {
    match run_m3_step4_suite(manifest_path, disk_config_path, lock_path, scratch_dir) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "m3-step4: ok={} cases={}/{} elapsed={:.1}s",
                    report.ok,
                    report.cases.iter().filter(|c| c.passed).count(),
                    report.cases.len(),
                    report.elapsed_ms / 1000.0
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
            emit_error(json_mode, "E_M3_STEP4", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn run_test_m3_e3(
    manifest_path: &Path,
    disk_config_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    json_mode: bool,
) -> ExitCode {
    match run_m3_e3_suite(manifest_path, disk_config_path, lock_path, scratch_dir) {
        Ok(report) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            } else {
                println!(
                    "m3-e3: ok={} winning_backend={:?} zvol_e3a={} zvol_e3b={:?} e3c_onl={:?} e3c_deg={:?} e3c_repl={:?} elapsed={:.1}s",
                    report.ok,
                    report.winning_backend,
                    report.zvol_e3a.passed,
                    report.zvol_e3b.as_ref().map(|r| r.passed),
                    report.cross_backend_e3c_online.as_ref().map(|r| r.passed),
                    report.cross_backend_e3c_degraded.as_ref().map(|r| r.passed),
                    report
                        .cross_backend_e3c_disk_replace
                        .as_ref()
                        .map(|r| r.passed),
                    report.elapsed_ms / 1000.0
                );
            }
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            emit_error(json_mode, "E_M3_E3", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}
