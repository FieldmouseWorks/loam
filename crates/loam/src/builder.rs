use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::initrd::PackedSingleInitrd;
use crate::lock::verify_file_sha256;
use crate::scratch::{
    confine_scratch_file, confine_scratch_path, create_exclusive_confined_subdir,
    ensure_confined_dir, reject_symlinks_recursive,
};
use crate::spike0::extract_report_json;

pub const EXPECTED_KERNEL_RELEASE: &str = "6.18.71-2-lts";
const BUILDER_TIMEOUT: Duration = Duration::from_secs(1200);
const GUEST_TARGET: &str = "x86_64-unknown-linux-gnu";

/// Builds an FHS-linked workspace binary (`loam-init` or `loam-agent`) offline
/// using strictly scratch-local `CARGO_HOME`, `CARGO_TARGET_DIR`, and `TMPDIR`.
pub fn build_fhs_binary(package: &str, scratch_dir: &Path, tmpdir: &Path) -> Result<PathBuf> {
    build_fhs_binary_counted(package, scratch_dir, tmpdir, None)
}

/// Same as `build_fhs_binary`, incrementing `cargo_counter` strictly at the
/// actual host `cargo` spawn site (S3).
pub fn build_fhs_binary_counted(
    package: &str,
    scratch_dir: &Path,
    tmpdir: &Path,
    cargo_counter: Option<&mut u64>,
) -> Result<PathBuf> {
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

    // Explicit --target keeps guest flags off host build scripts and proc macros.
    // Hosts that inject library paths can supply a guest-only compiler driver.
    let mut cargo = Command::new("cargo");
    if let Some(linker) = std::env::var_os("LOAM_GUEST_LINKER") {
        cargo.env("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", linker);
    }
    cargo
        .current_dir(workspace_root)
        .env("CARGO_HOME", &cargo_home)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("CARGO_BUILD_BUILD_DIR", &target_dir)
        .env("TMPDIR", tmpdir)
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env(
            "RUSTFLAGS",
            "-C link-arg=-Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
        )
        .args([
            "build",
            "--frozen",
            "--offline",
            "--target",
            GUEST_TARGET,
            "-p",
            package,
            "--target-dir",
        ])
        .arg(&target_dir);
    if let Some(counter) = cargo_counter {
        *counter += 1;
    }
    let status = cargo
        .status()
        .with_context(|| format!("spawning offline cargo build for {package}"))?;
    ensure!(
        status.success(),
        "offline cargo build -p {package} failed ({status})"
    );

    let bin = confine_scratch_file(&target_dir.join(GUEST_TARGET).join("debug").join(package))?;
    ensure!(
        bin.is_file(),
        "built {package} missing at {}",
        bin.display()
    );
    Ok(bin)
}

/// Verifies the cached builder QCOW2 is standalone (format=qcow2 and zero
/// embedded backing-file reference) and creates a disposable CoW overlay
/// strictly confined inside scratch.
pub fn create_builder_overlay(
    backing_qcow2: &Path,
    overlay_path: &Path,
    tmpdir: &Path,
) -> Result<PathBuf> {
    let backing = confine_scratch_file(backing_qcow2)?;
    verify_standalone_qcow2(&backing, tmpdir)?;
    let overlay = confine_scratch_file(overlay_path)?;
    ensure!(
        !overlay.exists(),
        "overlay target {} already exists",
        overlay.display()
    );

    let out = Command::new("qemu-img")
        .env("TMPDIR", tmpdir)
        .args(["create", "-f", "qcow2", "-F", "qcow2", "-b"])
        .arg(&backing)
        .arg(&overlay)
        .output()
        .context("spawning qemu-img create for disposable builder overlay")?;
    ensure!(
        out.status.success(),
        "qemu-img create failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(overlay)
}

fn verify_standalone_qcow2(image: &Path, tmpdir: &Path) -> Result<()> {
    let out = Command::new("qemu-img")
        .env("TMPDIR", tmpdir)
        .args(["info", "--output=json"])
        .arg(image)
        .output()
        .with_context(|| format!("inspecting qcow2 metadata for {}", image.display()))?;
    ensure!(
        out.status.success(),
        "qemu-img info failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let info: serde_json::Value =
        serde_json::from_slice(&out.stdout).context("parsing qemu-img info JSON")?;
    ensure!(
        info.get("format").and_then(serde_json::Value::as_str) == Some("qcow2"),
        "builder image {} must have format=qcow2",
        image.display()
    );
    ensure!(
        info.get("backing-filename").is_none(),
        "builder image {} must be standalone with no embedded backing-filename",
        image.display()
    );
    if let Some(fs_data) = info.get("format-specific").and_then(|v| v.get("data")) {
        ensure!(
            fs_data.get("data-file").is_none(),
            "builder image {} must not reference an external qcow2 data-file",
            image.display()
        );
        ensure!(
            fs_data
                .get("data-file-raw")
                .and_then(serde_json::Value::as_bool)
                != Some(true),
            "builder image {} must not enable qcow2 data-file-raw",
            image.display()
        );
    }
    Ok(())
}

/// Boots the disposable Arch builder KVM guest (`-nic none`, read-only 9p
/// `loam_cargo` + `loam_in` containing ONLY verified locked artifacts, plus
/// optional writable `/dev/vdb` `seed-store.ext4`) and parses its JSON report.
#[allow(clippy::too_many_arguments)]
pub fn run_builder_kvm_json<T: for<'de> Deserialize<'de>>(
    assets: &PackedSingleInitrd,
    overlay_qcow2: &Path,
    store_disk: Option<&Path>,
    cargo_home_dir: &Path,
    in_dir: &Path,
    agent_mode: &str,
    tmpdir: &Path,
) -> Result<T> {
    verify_file_sha256(&assets.vmlinuz_path, &assets.vmlinuz_sha256)
        .context("verifying builder vmlinuz sha256 before QEMU launch")?;
    verify_file_sha256(&assets.initrd_path, &assets.initrd_sha256)
        .context("verifying builder initrd sha256 before QEMU launch")?;
    let overlay = confine_scratch_file(overlay_qcow2)?;
    let cargo_home_dir = confine_scratch_path(cargo_home_dir)?;
    let in_dir = confine_scratch_path(in_dir)?;

    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.env("TMPDIR", tmpdir)
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-m",
            "6144M",
            "-smp",
            "4",
            "-nographic",
            "-no-reboot",
            "-nodefaults",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-kernel",
        ])
        .arg(&assets.vmlinuz_path)
        .arg("-initrd")
        .arg(&assets.initrd_path)
        .arg("-append")
        .arg(format!(
            "console=ttyS0 panic=-1 quiet loam.mode=builder-boot loam.agent_mode={agent_mode}"
        ))
        .arg("-drive")
        .arg(format!("file={},format=qcow2,if=virtio", overlay.display()));

    if let Some(store) = store_disk {
        let store = confine_scratch_file(store)?;
        cmd.arg("-drive").arg(format!(
            "file={},format=raw,if=virtio,readonly=off",
            store.display()
        ));
    }

    cmd.arg("-virtfs")
        .arg(format!(
            "local,path={},mount_tag=loam_cargo,security_model=none,readonly=on",
            cargo_home_dir.display()
        ))
        .arg("-virtfs")
        .arg(format!(
            "local,path={},mount_tag=loam_in,security_model=none,readonly=on",
            in_dir.display()
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    run_qemu_and_parse_json(cmd, BUILDER_TIMEOUT)
}

pub fn run_qemu_and_parse_json<T: for<'de> Deserialize<'de>>(
    mut cmd: Command,
    timeout: Duration,
) -> Result<T> {
    let mut child = cmd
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

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait().context("waiting on qemu")? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let out = out_thread.join().unwrap_or_default();
            let err = err_thread.join().unwrap_or_default();
            bail!("KVM guest timed out after {timeout:?}\nstdout:\n{out}\nstderr:\n{err}");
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

pub fn create_unique_subdir(scratch_dir: &Path, bucket: &str) -> Result<PathBuf> {
    let base = ensure_confined_dir(&scratch_dir.join(bucket))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let name = format!("run-{}-{nanos}", std::process::id());
    create_exclusive_confined_subdir(&base, &name)
}
