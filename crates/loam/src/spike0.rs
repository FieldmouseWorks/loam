use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::initrd::{PackedBootAssets, pack_spike0_assets};
use crate::lock::{SpikeLock, verify_file_sha256};
use crate::scratch::{
    confine_scratch_file, confine_scratch_path, copy_to_new_scratch_file,
    create_exclusive_confined_subdir, create_exclusive_scratch_file, ensure_confined_dir,
    open_rdwr_scratch_file, reject_symlinks_recursive,
};

const REPORT_BEGIN: &str = "LOAM_REPORT_BEGIN";
const REPORT_END: &str = "LOAM_REPORT_END";
const EXPECTED_KERNEL_RELEASE: &str = "6.18.71-2-lts";
const DISK_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const BLOCK_SIZE: u64 = 4096;
const VM_TIMEOUT: Duration = Duration::from_secs(60);
const PAYLOAD_A_PREFIX: &[u8] = b"LOAM-SPIKE0-EXTERNAL-PAYLOAD-A-V1\n";
const EIO_ERRNO: i32 = 5;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SetupReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    pub img_a_digest: String,
    pub img_b_digest: String,
    pub obj_a_digest: String,
    pub obj_b_digest: String,
    pub obj_a_first_block: u64,
    pub payload_a_sha256: String,
    pub payload_size: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    pub detected_insecure: Option<bool>,
    pub failed_phase: Option<String>,
    pub error_kind: Option<String>,
    pub errno: Option<i32>,
    pub error: Option<String>,
    pub mount_line: Option<String>,
    pub payload_sha256: Option<String>,
    pub bytes_read: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TamperReport {
    pub ok: bool,
    pub case_name: String,
    pub kernel_release: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseOutcome {
    pub name: String,
    pub passed: bool,
    pub expectation: String,
    pub detected_insecure: Option<bool>,
    pub failed_phase: Option<String>,
    pub error_kind: Option<String>,
    pub errno: Option<i32>,
    pub error: Option<String>,
    pub mount_line: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Spike0Report {
    pub ok: bool,
    pub work_dir: String,
    pub kernel_release: String,
    pub vmlinuz_sha256: String,
    pub verify_initrd_sha256: String,
    pub img_a_digest: String,
    pub obj_a_digest: String,
    pub obj_a_first_block: u64,
    pub pgp_verified_packages: usize,
    pub cases: Vec<CaseOutcome>,
}

pub fn run_spike0(lock_path: &Path, scratch_dir: &Path) -> Result<Spike0Report> {
    let scratch_dir = ensure_confined_dir(scratch_dir)?;
    let (lock, _lock_sha) = SpikeLock::from_file(lock_path)?;
    let cache_dir = confine_scratch_path(&scratch_dir.join("cache"))?;
    let verified_cache = lock.verify_cache(&cache_dir)?;

    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;
    let loam_init_bin = build_fhs_loam_init(&scratch_dir, &tmpdir)?;
    let work_dir = create_unique_run_dir(&scratch_dir)?;

    let assets = pack_spike0_assets(&verified_cache, &loam_init_bin, &work_dir.join("boot"))?;
    let golden_disk = create_raw_disk(&work_dir.join("seed-store.ext4"), DISK_SIZE_BYTES)?;

    let setup: SetupReport = run_kvm_json(
        &assets.vmlinuz_path,
        &assets.vmlinuz_sha256,
        &assets.setup_initrd_path,
        &assets.setup_initrd_sha256,
        &golden_disk,
        false,
        "loam.mode=spike0-setup",
        &tmpdir,
    )
    .context("running spike0 setup guest")?;
    ensure!(setup.ok, "spike0 setup guest reported ok=false");
    ensure!(
        setup.kernel_release == EXPECTED_KERNEL_RELEASE,
        "setup guest kernel release '{}' != expected '{EXPECTED_KERNEL_RELEASE}'",
        setup.kernel_release
    );

    let mut cases = Vec::new();
    cases.push(run_happy_case(&assets, &golden_disk, &setup, &tmpdir)?);

    for spec in guest_tamper_specs() {
        let outcome =
            run_guest_tamper_case(&assets, &work_dir, &golden_disk, &setup, &spec, &tmpdir)?;
        cases.push(outcome);
    }

    cases.push(run_offline_corrupt_case(
        &assets,
        &work_dir,
        &golden_disk,
        &setup,
        &tmpdir,
    )?);

    let ok = cases.iter().all(|c| c.passed);
    Ok(Spike0Report {
        ok,
        work_dir: work_dir.display().to_string(),
        kernel_release: setup.kernel_release,
        vmlinuz_sha256: assets.vmlinuz_sha256,
        verify_initrd_sha256: assets.verify_initrd_sha256,
        img_a_digest: setup.img_a_digest,
        obj_a_digest: setup.obj_a_digest,
        obj_a_first_block: setup.obj_a_first_block,
        pgp_verified_packages: verified_cache.pgp_signers.len(),
        cases,
    })
}

fn create_unique_run_dir(scratch_dir: &Path) -> Result<PathBuf> {
    let base = ensure_confined_dir(&scratch_dir.join("spike0"))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let name = format!("run-{}-{nanos}", std::process::id());
    create_exclusive_confined_subdir(&base, &name)
}

struct TamperCaseSpec {
    name: &'static str,
    explicit_only: bool,
    expected_phase: &'static str,
    expected_error_kind: Option<&'static str>,
    expected_errno: Option<i32>,
    require_detected_insecure: Option<bool>,
    expectation: &'static str,
}

fn guest_tamper_specs() -> [TamperCaseSpec; 5] {
    [
        TamperCaseSpec {
            name: "case5-sub-erofs",
            explicit_only: false,
            expected_phase: "mount_digest",
            expected_error_kind: Some("verity_digest_mismatch"),
            expected_errno: None,
            require_detected_insecure: Some(false),
            expectation: "mount_digest rejects substituted verity-enabled EROFS image with DigestMismatch",
        },
        TamperCaseSpec {
            name: "case6-swap-verity-obj",
            explicit_only: false,
            expected_phase: "read_payload",
            expected_error_kind: Some("io_eio"),
            expected_errno: Some(EIO_ERRNO),
            require_detected_insecure: Some(false),
            expectation: "overlayfs verity=require rejects swapped verity backing object with EIO",
        },
        TamperCaseSpec {
            name: "case7-swap-plain-obj",
            explicit_only: false,
            expected_phase: "read_payload",
            expected_error_kind: Some("io_eio"),
            expected_errno: Some(EIO_ERRNO),
            require_detected_insecure: Some(false),
            expectation: "overlayfs verity=require rejects plain non-verity backing object with EIO",
        },
        TamperCaseSpec {
            name: "case9a-plain-meta",
            explicit_only: false,
            expected_phase: "require_verity",
            expected_error_kind: None,
            expected_errno: None,
            require_detected_insecure: Some(true),
            expectation: "repo.require_verity() fails fast on plain non-verity meta.json",
        },
        TamperCaseSpec {
            name: "case9b-plain-meta-and-plain-image",
            explicit_only: true,
            expected_phase: "mount_digest",
            expected_error_kind: Some("verity_missing"),
            expected_errno: None,
            require_detected_insecure: Some(true),
            expectation: "Explicit(VerityState::Enabled) still rejects plain image with VerityMissing after proving meta.json downgraded",
        },
    ]
}

fn run_happy_case(
    assets: &PackedBootAssets,
    golden_disk: &Path,
    setup: &SetupReport,
    tmpdir: &Path,
) -> Result<CaseOutcome> {
    let report: VerifyReport = run_kvm_json(
        &assets.vmlinuz_path,
        &assets.vmlinuz_sha256,
        &assets.verify_initrd_path,
        &assets.verify_initrd_sha256,
        golden_disk,
        true,
        &format!(
            "loam.mode=spike0-verify loam.expected={}",
            setup.img_a_digest
        ),
        tmpdir,
    )
    .context("running valid cold-boot verifier guest")?;

    let passed = evaluate_happy_report(&report, &setup.payload_a_sha256, setup.payload_size);
    Ok(CaseOutcome {
        name: "valid-cold-boot".to_string(),
        passed,
        expectation: "cold-boot ro mount passes require_verity + Explicit(Enabled) + mount_digest + full payload read".to_string(),
        detected_insecure: report.detected_insecure,
        failed_phase: report.failed_phase,
        error_kind: report.error_kind,
        errno: report.errno,
        error: report.error,
        mount_line: report.mount_line,
    })
}

fn run_guest_tamper_case(
    assets: &PackedBootAssets,
    work_dir: &Path,
    golden_disk: &Path,
    setup: &SetupReport,
    spec: &TamperCaseSpec,
    tmpdir: &Path,
) -> Result<CaseOutcome> {
    let copy = copy_to_new_scratch_file(golden_disk, &work_dir.join(format!("{}.ext4", spec.name)))
        .with_context(|| format!("copying disk for {}", spec.name))?;

    let tamper_cmdline = format!(
        "loam.mode=spike0-tamper loam.tamper={} loam.img_a={} loam.img_b={} loam.obj_a={} loam.obj_b={}",
        spec.name, setup.img_a_digest, setup.img_b_digest, setup.obj_a_digest, setup.obj_b_digest
    );
    let tamper_res: TamperReport = run_kvm_json(
        &assets.vmlinuz_path,
        &assets.vmlinuz_sha256,
        &assets.setup_initrd_path,
        &assets.setup_initrd_sha256,
        &copy,
        false,
        &tamper_cmdline,
        tmpdir,
    )
    .with_context(|| format!("running tamper mutator guest for {}", spec.name))?;
    ensure!(
        tamper_res.ok && tamper_res.kernel_release == EXPECTED_KERNEL_RELEASE,
        "tamper mutator guest failed or wrong kernel for {}: {:?}",
        spec.name,
        tamper_res
    );

    let verify_mode = if spec.explicit_only {
        "spike0-verify-explicit-only"
    } else {
        "spike0-verify"
    };
    let report: VerifyReport = run_kvm_json(
        &assets.vmlinuz_path,
        &assets.vmlinuz_sha256,
        &assets.verify_initrd_path,
        &assets.verify_initrd_sha256,
        &copy,
        true,
        &format!(
            "loam.mode={verify_mode} loam.expected={}",
            setup.img_a_digest
        ),
        tmpdir,
    )
    .with_context(|| format!("running cold-boot verifier guest for {}", spec.name))?;

    let passed = evaluate_rejection_report(
        &report,
        spec.expected_phase,
        spec.expected_error_kind,
        spec.expected_errno,
        spec.require_detected_insecure,
    );
    Ok(CaseOutcome {
        name: spec.name.to_string(),
        passed,
        expectation: spec.expectation.to_string(),
        detected_insecure: report.detected_insecure,
        failed_phase: report.failed_phase,
        error_kind: report.error_kind,
        errno: report.errno,
        error: report.error,
        mount_line: report.mount_line,
    })
}

fn run_offline_corrupt_case(
    assets: &PackedBootAssets,
    work_dir: &Path,
    golden_disk: &Path,
    setup: &SetupReport,
    tmpdir: &Path,
) -> Result<CaseOutcome> {
    let copy = copy_to_new_scratch_file(golden_disk, &work_dir.join("case8-offline-corrupt.ext4"))
        .context("copying disk for case8-offline-corrupt")?;
    corrupt_block_on_disk(&copy, setup.obj_a_first_block, PAYLOAD_A_PREFIX)?;

    let report: VerifyReport = run_kvm_json(
        &assets.vmlinuz_path,
        &assets.vmlinuz_sha256,
        &assets.verify_initrd_path,
        &assets.verify_initrd_sha256,
        &copy,
        true,
        &format!(
            "loam.mode=spike0-verify loam.expected={}",
            setup.img_a_digest
        ),
        tmpdir,
    )
    .context("running cold-boot verifier guest for case8-offline-corrupt")?;

    let passed = evaluate_rejection_report(
        &report,
        "read_payload",
        Some("io_eio"),
        Some(EIO_ERRNO),
        Some(false),
    );
    Ok(CaseOutcome {
        name: "case8-offline-corrupt".to_string(),
        passed,
        expectation: "offline byte flip in backing data block causes cold read EIO".to_string(),
        detected_insecure: report.detected_insecure,
        failed_phase: report.failed_phase,
        error_kind: report.error_kind,
        errno: report.errno,
        error: report.error,
        mount_line: report.mount_line,
    })
}

pub fn evaluate_happy_report(
    report: &VerifyReport,
    expected_sha256: &str,
    expected_size: usize,
) -> bool {
    report.ok
        && report.kernel_release == EXPECTED_KERNEL_RELEASE
        && report.detected_insecure == Some(false)
        && report.failed_phase.is_none()
        && report.bytes_read == Some(expected_size)
        && report.payload_sha256.as_deref() == Some(expected_sha256)
        && report
            .mount_line
            .as_deref()
            .is_some_and(|line| line.contains("verity=require"))
}

pub fn evaluate_rejection_report(
    report: &VerifyReport,
    expected_phase: &str,
    expected_error_kind: Option<&str>,
    expected_errno: Option<i32>,
    require_detected_insecure: Option<bool>,
) -> bool {
    if report.ok || report.kernel_release != EXPECTED_KERNEL_RELEASE {
        return false;
    }
    if report.failed_phase.as_deref() != Some(expected_phase) {
        return false;
    }
    if let Some(kind) = expected_error_kind
        && report.error_kind.as_deref() != Some(kind)
    {
        return false;
    }
    if let Some(code) = expected_errno
        && report.errno != Some(code)
    {
        return false;
    }
    if let Some(expected_insecure) = require_detected_insecure
        && report.detected_insecure != Some(expected_insecure)
    {
        return false;
    }
    true
}

pub fn corrupt_block_on_disk(
    disk_path: &Path,
    block_num: u64,
    expected_prefix: &[u8],
) -> Result<()> {
    let mut file = open_rdwr_scratch_file(disk_path)?;
    corrupt_block_in_stream(&mut file, block_num, expected_prefix)?;
    file.sync_all()?;
    Ok(())
}

pub fn corrupt_block_in_stream<S: Read + Write + Seek>(
    stream: &mut S,
    block_num: u64,
    expected_prefix: &[u8],
) -> Result<()> {
    let offset = block_num
        .checked_mul(BLOCK_SIZE)
        .context("block byte offset overflow")?;
    stream
        .seek(SeekFrom::Start(offset))
        .with_context(|| format!("seeking to offset {offset}"))?;

    let mut head = vec![0u8; expected_prefix.len()];
    stream
        .read_exact(&mut head)
        .with_context(|| format!("reading prefix at offset {offset}"))?;
    ensure!(
        head == expected_prefix,
        "disk block {block_num} (offset {offset}) did not match expected external object prefix"
    );

    stream.seek(SeekFrom::Start(offset))?;
    let flipped = [head[0] ^ 0xff];
    stream.write_all(&flipped)?;
    Ok(())
}

fn build_fhs_loam_init(scratch_dir: &Path, tmpdir: &Path) -> Result<PathBuf> {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .context("locating workspace root")?;
    let cargo_home = confine_scratch_path(&scratch_dir.join("cache/cargo-home"))?;
    ensure!(
        cargo_home.is_dir(),
        "scratch cargo-home missing at {} (run `loam fetch-lock` first)",
        cargo_home.display()
    );
    reject_symlinks_recursive(&cargo_home)?;
    let target_dir = ensure_confined_dir(&scratch_dir.join("target-initrd"))?;
    reject_symlinks_recursive(&target_dir)?;
    reject_symlinks_recursive(tmpdir)?;

    let status = Command::new("cargo")
        .current_dir(workspace_root)
        .env("CARGO_HOME", &cargo_home)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("TMPDIR", tmpdir)
        .env("NIX_DONT_SET_RPATH_x86_64_unknown_linux_gnu", "1")
        .env(
            "RUSTFLAGS",
            "-C link-arg=-Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
        )
        .args([
            "build",
            "--frozen",
            "--offline",
            "-p",
            "loam-init",
            "--target-dir",
        ])
        .arg(&target_dir)
        .status()
        .context("spawning offline cargo build for loam-init")?;
    ensure!(
        status.success(),
        "offline cargo build -p loam-init failed ({status})"
    );

    let bin = confine_scratch_file(&target_dir.join("debug/loam-init"))?;
    ensure!(
        bin.is_file(),
        "built loam-init missing at {}",
        bin.display()
    );
    Ok(bin)
}

fn create_raw_disk(path: &Path, size_bytes: u64) -> Result<PathBuf> {
    let (norm, file) = create_exclusive_scratch_file(path)?;
    file.set_len(size_bytes)
        .with_context(|| format!("sizing raw disk {}", norm.display()))?;
    file.sync_all()?;
    Ok(norm)
}

#[allow(clippy::too_many_arguments)]
fn run_kvm_json<T: for<'de> Deserialize<'de>>(
    vmlinuz: &Path,
    expected_vmlinuz_sha256: &str,
    initrd: &Path,
    expected_initrd_sha256: &str,
    disk: &Path,
    read_only: bool,
    extra_cmdline: &str,
    tmpdir: &Path,
) -> Result<T> {
    verify_file_sha256(vmlinuz, expected_vmlinuz_sha256)
        .context("verifying vmlinuz sha256 before QEMU launch")?;
    verify_file_sha256(initrd, expected_initrd_sha256)
        .context("verifying initrd sha256 before QEMU launch")?;
    let disk = confine_scratch_file(disk)?;

    let ro_flag = if read_only { "on" } else { "off" };
    let drive_arg = format!(
        "file={},format=raw,if=virtio,readonly={ro_flag}",
        disk.display()
    );
    let append = format!("console=ttyS0 panic=-1 quiet {extra_cmdline}");

    let mut child = Command::new("qemu-system-x86_64")
        .env("TMPDIR", tmpdir)
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-m",
            "512M",
            "-smp",
            "2",
            "-nographic",
            "-no-reboot",
            "-nodefaults",
            "-serial",
            "stdio",
            "-kernel",
        ])
        .arg(vmlinuz)
        .arg("-initrd")
        .arg(initrd)
        .arg("-append")
        .arg(&append)
        .arg("-drive")
        .arg(&drive_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning qemu-system-x86_64 (requires /dev/kvm)")?;

    let mut stdout_pipe = child.stdout.take().context("missing qemu stdout")?;
    let mut stderr_pipe = child.stderr.take().context("missing qemu stderr")?;
    let out_thread = thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout_pipe.read_to_string(&mut buf);
        buf
    });
    let err_thread = thread::spawn(move || {
        let mut buf = String::new();
        let _ = stderr_pipe.read_to_string(&mut buf);
        buf
    });

    let deadline = Instant::now() + VM_TIMEOUT;
    let status = loop {
        if let Some(st) = child.try_wait().context("waiting on qemu")? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let out = out_thread.join().unwrap_or_default();
            let err = err_thread.join().unwrap_or_default();
            bail!("KVM guest timed out after {VM_TIMEOUT:?}\nstdout:\n{out}\nstderr:\n{err}");
        }
        thread::sleep(Duration::from_millis(25));
    };

    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    ensure!(
        status.success(),
        "KVM guest exited non-zero ({status})\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let json = extract_report_json(&stdout).with_context(|| {
        format!("KVM guest produced no structured report\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })?;
    serde_json::from_str(json).with_context(|| format!("parsing guest JSON report: {json}"))
}

pub fn extract_report_json(console_output: &str) -> Result<&str> {
    let mut lines = console_output.lines();
    while let Some(line) = lines.next() {
        if line.trim() == REPORT_BEGIN {
            let payload = lines
                .next()
                .context("missing JSON line after LOAM_REPORT_BEGIN")?
                .trim();
            let end = lines
                .next()
                .context("missing LOAM_REPORT_END after JSON line")?
                .trim();
            ensure!(end == REPORT_END, "expected {REPORT_END}, got '{end}'");
            return Ok(payload);
        }
    }
    bail!("missing {REPORT_BEGIN} marker in guest output")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn extracts_report_json_and_rejects_crash_without_sentinel() {
        let log = "[    0.123] Linux version 6.18.71-2-lts\nLOAM_REPORT_BEGIN\n{\"ok\":true}\nLOAM_REPORT_END\nreboot: Power down\n";
        assert_eq!(extract_report_json(log).unwrap(), "{\"ok\":true}");

        let panic_log = "[    0.500] Kernel panic - not syncing: Attempted to kill init!\n";
        assert!(extract_report_json(panic_log).is_err());
    }

    #[test]
    fn corrupt_block_verifies_prefix_and_flips_first_byte_in_memory() {
        let mut disk = vec![0u8; 8192];
        disk[4096..4096 + PAYLOAD_A_PREFIX.len()].copy_from_slice(PAYLOAD_A_PREFIX);
        let mut cursor = Cursor::new(disk);

        assert!(corrupt_block_in_stream(&mut cursor, 0, PAYLOAD_A_PREFIX).is_err());
        corrupt_block_in_stream(&mut cursor, 1, PAYLOAD_A_PREFIX).unwrap();

        let mutated = cursor.into_inner();
        assert_eq!(mutated[4096], PAYLOAD_A_PREFIX[0] ^ 0xff);
        assert_eq!(
            &mutated[4097..4096 + PAYLOAD_A_PREFIX.len()],
            &PAYLOAD_A_PREFIX[1..]
        );
    }

    #[test]
    fn evaluator_requires_exact_error_kind_kernel_release_and_rejects_missing_image() {
        let missing_case5 = VerifyReport {
            ok: false,
            mode: "spike0-verify".into(),
            kernel_release: EXPECTED_KERNEL_RELEASE.into(),
            detected_insecure: Some(false),
            failed_phase: Some("mount_digest".into()),
            error_kind: Some("image_not_found".into()),
            errno: None,
            error: Some("image not found".into()),
            mount_line: None,
            payload_sha256: None,
            bytes_read: None,
        };
        assert!(!evaluate_rejection_report(
            &missing_case5,
            "mount_digest",
            Some("verity_digest_mismatch"),
            None,
            Some(false),
        ));

        let mismatch_case5 = VerifyReport {
            error_kind: Some("verity_digest_mismatch".into()),
            ..missing_case5.clone()
        };
        assert!(evaluate_rejection_report(
            &mismatch_case5,
            "mount_digest",
            Some("verity_digest_mismatch"),
            None,
            Some(false),
        ));

        // Case 9b: keep every other field matching (including detected_insecure = true)
        // and vary only error_kind so missing-image rejection proves the error_kind check.
        let missing_case9b = VerifyReport {
            mode: "spike0-verify-explicit-only".into(),
            detected_insecure: Some(true),
            error_kind: Some("image_not_found".into()),
            ..missing_case5
        };
        assert!(!evaluate_rejection_report(
            &missing_case9b,
            "mount_digest",
            Some("verity_missing"),
            None,
            Some(true),
        ));
        let valid_case9b = VerifyReport {
            error_kind: Some("verity_missing".into()),
            ..missing_case9b
        };
        assert!(evaluate_rejection_report(
            &valid_case9b,
            "mount_digest",
            Some("verity_missing"),
            None,
            Some(true),
        ));

        let wrong_kernel = VerifyReport {
            kernel_release: "6.12.0-other".into(),
            ..mismatch_case5
        };
        assert!(!evaluate_rejection_report(
            &wrong_kernel,
            "mount_digest",
            Some("verity_digest_mismatch"),
            None,
            Some(false),
        ));
    }
}
