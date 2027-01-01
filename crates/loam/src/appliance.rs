use std::collections::BTreeMap;
use std::fs;
use std::io::{BufReader, BufWriter, ErrorKind, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::rpc::{
    AgentCounters, AgentPayload, AgentReady, AgentRequest, AgentResponse, ConfigFilePayload,
    LockedPkgSpec, RPC_PORT_NAME, RPC_PROTOCOL_VERSION, encode_base64, read_bounded_json_line,
    write_json_line,
};
use loam_core::vendor_units::VendorUnitsBaseline;
use serde::Serialize;

use crate::builder::EXPECTED_KERNEL_RELEASE;
use crate::initrd::PackedSingleInitrd;
use crate::lock::verify_file_sha256;
use crate::render::RenderedConfig;
use crate::scratch::{
    confine_scratch_file, confine_scratch_path, ensure_confined_dir, write_new_scratch_file,
};
use crate::seed_lock::{SeedLock, VerifiedSeedCache};
use crate::tier3::stage_locked_mirror_hardlinks;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_UNIX_SOCK_PATH_BYTES: usize = 104;

pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(60);
pub const HEAVY_BUILD_RPC_TIMEOUT: Duration = Duration::from_secs(1200);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HostCounters {
    pub host_pacman_invocations: u64,
    pub host_cargo_invocations: u64,
    pub config_render_count: u64,
    pub rpc_has_image_calls: u64,
    pub rpc_build_base_calls: u64,
    pub rpc_build_apps_calls: u64,
    pub rpc_ingest_config_calls: u64,
    pub rpc_verify_tier2_calls: u64,
}

impl HostCounters {
    pub fn delta_since(&self, earlier: &Self) -> Self {
        Self {
            host_pacman_invocations: self
                .host_pacman_invocations
                .saturating_sub(earlier.host_pacman_invocations),
            host_cargo_invocations: self
                .host_cargo_invocations
                .saturating_sub(earlier.host_cargo_invocations),
            config_render_count: self
                .config_render_count
                .saturating_sub(earlier.config_render_count),
            rpc_has_image_calls: self
                .rpc_has_image_calls
                .saturating_sub(earlier.rpc_has_image_calls),
            rpc_build_base_calls: self
                .rpc_build_base_calls
                .saturating_sub(earlier.rpc_build_base_calls),
            rpc_build_apps_calls: self
                .rpc_build_apps_calls
                .saturating_sub(earlier.rpc_build_apps_calls),
            rpc_ingest_config_calls: self
                .rpc_ingest_config_calls
                .saturating_sub(earlier.rpc_ingest_config_calls),
            rpc_verify_tier2_calls: self
                .rpc_verify_tier2_calls
                .saturating_sub(earlier.rpc_verify_tier2_calls),
        }
    }
}

/// Persistent warm KVM builder & Tier 2 verifier appliance speaking bounded
/// JSON-line RPC over virtio-serial (`org.loam.rpc.v1`), strictly confined to
/// scratch paths with zero host `sudo` and zero networking (`-nic none`).
pub struct WarmAppliance {
    child: Child,
    reader: BufReader<UnixStream>,
    writer: BufWriter<UnixStream>,
    stdout_thread: Option<JoinHandle<String>>,
    stderr_thread: Option<JoinHandle<String>>,
    socket_path: PathBuf,
    kernel_release: String,
    quiesced: bool,
    latest_guest_counters: AgentCounters,
}

impl WarmAppliance {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        assets: &PackedSingleInitrd,
        overlay_qcow2: &Path,
        store_disk: &Path,
        cargo_home_dir: &Path,
        in_dir: &Path,
        run_dir: &Path,
        tmpdir: &Path,
    ) -> Result<Self> {
        Self::start_with_out_dir(
            assets,
            overlay_qcow2,
            store_disk,
            cargo_home_dir,
            in_dir,
            None,
            run_dir,
            tmpdir,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_with_out_dir(
        assets: &PackedSingleInitrd,
        overlay_qcow2: &Path,
        store_disk: &Path,
        cargo_home_dir: &Path,
        in_dir: &Path,
        out_dir: Option<&Path>,
        run_dir: &Path,
        tmpdir: &Path,
    ) -> Result<Self> {
        verify_file_sha256(&assets.vmlinuz_path, &assets.vmlinuz_sha256)
            .context("verifying warm builder vmlinuz sha256 before QEMU launch")?;
        verify_file_sha256(&assets.initrd_path, &assets.initrd_sha256)
            .context("verifying warm builder initrd sha256 before QEMU launch")?;
        let overlay = confine_scratch_file(overlay_qcow2)?;
        let store = confine_scratch_file(store_disk)?;
        let cargo_home = confine_scratch_path(cargo_home_dir)?;
        let in_dir = confine_scratch_path(in_dir)?;
        let out_dir = match out_dir {
            Some(p) => Some(ensure_confined_dir(p)?),
            None => None,
        };
        let run_dir = confine_scratch_path(run_dir)?;

        let socket_path = confine_scratch_file(&run_dir.join("rpc.sock"))?;
        let sock_str = socket_path.to_string_lossy();
        ensure!(
            sock_str.len() < MAX_UNIX_SOCK_PATH_BYTES,
            "virtio-serial socket path '{sock_str}' exceeds {MAX_UNIX_SOCK_PATH_BYTES} bytes"
        );
        ensure!(
            !socket_path.exists(),
            "RPC socket {} already exists",
            socket_path.display()
        );

        let listener = UnixListener::bind(&socket_path).with_context(|| {
            format!("binding virtio-serial RPC socket {}", socket_path.display())
        })?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        listener
            .set_nonblocking(true)
            .context("setting non-blocking mode on RPC listener")?;

        let mut cmd = build_warm_qemu_command(
            assets,
            &overlay,
            &store,
            &cargo_home,
            &in_dir,
            out_dir.as_deref(),
            &socket_path,
            tmpdir,
        );
        let mut child = cmd
            .spawn()
            .context("spawning warm KVM builder appliance (requires /dev/kvm)")?;
        let mut stdout_pipe = child.stdout.take().context("missing qemu stdout")?;
        let mut stderr_pipe = child.stderr.take().context("missing qemu stderr")?;
        let stdout_thread = thread::spawn(move || {
            let mut buf = String::new();
            let _ = stdout_pipe.read_to_string(&mut buf);
            buf
        });
        let stderr_thread = thread::spawn(move || {
            let mut buf = String::new();
            let _ = stderr_pipe.read_to_string(&mut buf);
            buf
        });

        let (stream, stdout_thread, stderr_thread) = accept_qemu_stream(
            &listener,
            &mut child,
            stdout_thread,
            stderr_thread,
            &socket_path,
        )?;
        stream
            .set_nonblocking(false)
            .context("switching RPC stream to blocking mode")?;
        stream.set_read_timeout(Some(READY_TIMEOUT))?;
        stream.set_write_timeout(Some(READY_TIMEOUT))?;

        let reader = BufReader::new(stream.try_clone().context("cloning RPC stream")?);
        let writer = BufWriter::new(stream);

        let mut appliance = Self {
            child,
            reader,
            writer,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            socket_path,
            kernel_release: String::new(),
            quiesced: false,
            latest_guest_counters: AgentCounters::default(),
        };
        appliance.read_ready_banner()?;
        Ok(appliance)
    }

    fn read_ready_banner(&mut self) -> Result<()> {
        let ready: AgentReady = match read_bounded_json_line(&mut self.reader) {
            Ok(Some(r)) => r,
            Ok(None) => {
                let logs = self.kill_and_collect_logs();
                bail!("warm KVM appliance closed RPC channel before ready banner\n{logs}");
            }
            Err(err) => {
                let logs = self.kill_and_collect_logs();
                bail!("failed reading warm KVM appliance ready banner: {err:#}\n{logs}");
            }
        };
        ensure!(
            ready.ready && ready.protocol == RPC_PROTOCOL_VERSION,
            "unexpected warm appliance ready banner: {ready:?}"
        );
        ensure!(
            ready.kernel_release == EXPECTED_KERNEL_RELEASE,
            "warm appliance kernel '{}' != expected '{EXPECTED_KERNEL_RELEASE}'",
            ready.kernel_release
        );
        self.kernel_release = ready.kernel_release;
        Ok(())
    }

    pub fn kernel_release(&self) -> &str {
        &self.kernel_release
    }

    pub fn latest_guest_counters(&self) -> &AgentCounters {
        &self.latest_guest_counters
    }

    pub fn call(&mut self, req: &AgentRequest, timeout: Duration) -> Result<AgentResponse> {
        self.writer.get_ref().set_write_timeout(Some(timeout))?;
        self.reader.get_ref().set_read_timeout(Some(timeout))?;
        write_json_line(&mut self.writer, req)?;
        let resp: AgentResponse = match read_bounded_json_line(&mut self.reader) {
            Ok(Some(r)) => r,
            Ok(None) => {
                let logs = self.kill_and_collect_logs();
                bail!("warm KVM appliance disconnected mid-RPC\n{logs}");
            }
            Err(err) => {
                let logs = self.kill_and_collect_logs();
                bail!("warm KVM appliance RPC read failed: {err:#}\n{logs}");
            }
        };
        self.latest_guest_counters = resp.total_counters.clone();
        Ok(resp)
    }

    pub fn call_ok(
        &mut self,
        req: &AgentRequest,
        timeout: Duration,
    ) -> Result<(AgentPayload, AgentCounters, AgentCounters)> {
        let resp = self.call(req, timeout)?;
        ensure!(
            resp.ok,
            "warm appliance RPC failed (kind={:?}): {}",
            resp.error_kind,
            resp.error.as_deref().unwrap_or("unknown error")
        );
        let payload = resp.payload.context("successful RPC missing payload")?;
        Ok((payload, resp.delta_counters, resp.total_counters))
    }

    pub fn quiesce_and_shutdown(mut self) -> Result<AgentCounters> {
        let (payload, _, total) =
            self.call_ok(&AgentRequest::QuiesceAndShutdown, SHUTDOWN_TIMEOUT)?;
        ensure!(
            matches!(payload, AgentPayload::Quiesced { unmounted: true }),
            "expected Quiesced {{ unmounted: true }}, got {payload:?}"
        );
        self.finish_shutdown()?;
        Ok(total)
    }

    /// Shuts down an installer RPC appliance where `/mnt/store` is owned
    /// read-only by `loam-init` (so `unmounted` may be `false`).
    pub fn quiesce_and_shutdown_installer(mut self) -> Result<()> {
        let (payload, _, _) = self.call_ok(&AgentRequest::QuiesceAndShutdown, SHUTDOWN_TIMEOUT)?;
        ensure!(
            matches!(payload, AgentPayload::Quiesced { .. }),
            "expected Quiesced payload, got {payload:?}"
        );
        self.finish_shutdown()
    }

    fn finish_shutdown(&mut self) -> Result<()> {
        self.quiesced = true;
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        loop {
            if self.child.try_wait()?.is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.stdout_thread.take().map(JoinHandle::join);
        let _ = self.stderr_thread.take().map(JoinHandle::join);
        let _ = fs::remove_file(&self.socket_path);
        Ok(())
    }

    /// Starts the disposable two-disk KVM installer RPC appliance
    /// (`loam.mode=installer-rpc`, `M3_SPEC.md` §4.4) attaching the source warm
    /// store read-only (`/dev/vda`), both target raw disks with explicit
    /// virtio-blk `serial=` properties, and the ro uncached `loam_in` 9p share.
    #[allow(clippy::too_many_arguments)]
    pub fn start_installer(
        vmlinuz_path: &Path,
        installer_initrd_path: &Path,
        source_store_disk: &Path,
        target_disks: &[(&Path, &str)],
        in_dir: &Path,
        run_dir: &Path,
        tmpdir: &Path,
    ) -> Result<Self> {
        ensure!(
            target_disks.len() == 2,
            "two-disk installer requires exactly 2 target disks, got {}",
            target_disks.len()
        );
        let vmlinuz = confine_scratch_file(vmlinuz_path)?;
        let initrd = confine_scratch_file(installer_initrd_path)?;
        let store = confine_scratch_file(source_store_disk)?;
        let in_dir = ensure_confined_dir(in_dir)?;
        let run_dir = ensure_confined_dir(run_dir)?;

        let socket_path = confine_scratch_file(&run_dir.join("installer-rpc.sock"))?;
        let sock_str = socket_path.to_string_lossy();
        ensure!(
            sock_str.len() < MAX_UNIX_SOCK_PATH_BYTES,
            "installer RPC socket path '{sock_str}' exceeds {MAX_UNIX_SOCK_PATH_BYTES} bytes"
        );
        ensure!(
            !socket_path.exists(),
            "installer RPC socket {} already exists",
            socket_path.display()
        );

        let listener = UnixListener::bind(&socket_path).with_context(|| {
            format!(
                "binding installer virtio-serial RPC socket {}",
                socket_path.display()
            )
        })?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        listener
            .set_nonblocking(true)
            .context("setting non-blocking mode on installer RPC listener")?;

        let cmd = build_installer_qemu_command(
            &vmlinuz,
            &initrd,
            &store,
            target_disks,
            &in_dir,
            &socket_path,
            tmpdir,
        )?;
        Self::spawn_and_connect(cmd, &listener, socket_path)
    }

    fn spawn_and_connect(
        mut cmd: Command,
        listener: &UnixListener,
        socket_path: PathBuf,
    ) -> Result<Self> {
        let mut child = cmd
            .spawn()
            .context("spawning KVM RPC appliance (requires /dev/kvm)")?;
        let mut stdout_pipe = child.stdout.take().context("missing qemu stdout")?;
        let mut stderr_pipe = child.stderr.take().context("missing qemu stderr")?;
        let stdout_thread = thread::spawn(move || {
            let mut buf = String::new();
            let _ = stdout_pipe.read_to_string(&mut buf);
            buf
        });
        let stderr_thread = thread::spawn(move || {
            let mut buf = String::new();
            let _ = stderr_pipe.read_to_string(&mut buf);
            buf
        });

        let (stream, stdout_thread, stderr_thread) = accept_qemu_stream(
            listener,
            &mut child,
            stdout_thread,
            stderr_thread,
            &socket_path,
        )?;
        stream
            .set_nonblocking(false)
            .context("switching RPC stream to blocking mode")?;
        stream.set_read_timeout(Some(READY_TIMEOUT))?;
        stream.set_write_timeout(Some(READY_TIMEOUT))?;

        let reader = BufReader::new(stream.try_clone().context("cloning RPC stream")?);
        let writer = BufWriter::new(stream);

        let mut appliance = Self {
            child,
            reader,
            writer,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            socket_path,
            kernel_release: String::new(),
            quiesced: false,
            latest_guest_counters: AgentCounters::default(),
        };
        appliance.read_ready_banner()?;
        Ok(appliance)
    }

    fn kill_and_collect_logs(&mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let out = self
            .stdout_thread
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let err = self
            .stderr_thread
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let _ = fs::remove_file(&self.socket_path);
        format!("stdout:\n{out}\nstderr:\n{err}")
    }
}

impl Drop for WarmAppliance {
    fn drop(&mut self) {
        if !self.quiesced {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = self.stdout_thread.take().map(JoinHandle::join);
            let _ = self.stderr_thread.take().map(JoinHandle::join);
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_warm_qemu_command(
    assets: &PackedSingleInitrd,
    overlay: &Path,
    store: &Path,
    cargo_home: &Path,
    in_dir: &Path,
    out_dir: Option<&Path>,
    socket_path: &Path,
    tmpdir: &Path,
) -> Command {
    let mut cmd = Command::new("qemu-system-x86_64");
    let append = if out_dir.is_some() {
        "console=ttyS0 panic=-1 quiet loam.mode=builder-boot loam.agent_mode=rpc-daemon loam.has_out_9p=1"
    } else {
        "console=ttyS0 panic=-1 quiet loam.mode=builder-boot loam.agent_mode=rpc-daemon"
    };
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
        .arg(append)
        .arg("-drive")
        .arg(format!("file={},format=qcow2,if=virtio", overlay.display()))
        .arg("-drive")
        .arg(format!(
            "file={},format=raw,if=virtio,readonly=off",
            store.display()
        ))
        .arg("-virtfs")
        .arg(format!(
            "local,path={},mount_tag=loam_cargo,security_model=none,readonly=on",
            cargo_home.display()
        ))
        .arg("-virtfs")
        .arg(format!(
            "local,path={},mount_tag=loam_in,security_model=none,readonly=on",
            in_dir.display()
        ));
    if let Some(out) = out_dir {
        cmd.arg("-virtfs").arg(format!(
            "local,path={},mount_tag=loam_out,security_model=none,readonly=off",
            out.display()
        ));
    }
    cmd.args(["-device", "virtio-serial-pci", "-chardev"])
        .arg(format!("socket,id=loamrpc,path={}", socket_path.display()))
        .args([
            "-device",
            &format!("virtserialport,chardev=loamrpc,name={RPC_PORT_NAME}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

#[allow(clippy::too_many_arguments)]
fn build_installer_qemu_command(
    vmlinuz: &Path,
    initrd: &Path,
    store: &Path,
    target_disks: &[(&Path, &str)],
    in_dir: &Path,
    socket_path: &Path,
    tmpdir: &Path,
) -> Result<Command> {
    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.env("TMPDIR", tmpdir)
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-m",
            "2048M",
            "-smp",
            "2",
            "-nographic",
            "-no-reboot",
            "-nodefaults",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-kernel",
        ])
        .arg(vmlinuz)
        .arg("-initrd")
        .arg(initrd)
        .arg("-append")
        .arg("console=ttyS0 panic=-1 quiet loam.mode=installer-rpc")
        .arg("-drive")
        .arg(format!(
            "id=srcstore,file={},format=raw,if=none,readonly=on",
            store.display()
        ))
        .arg("-device")
        .arg("virtio-blk-pci,drive=srcstore,serial=loam-src-store");

    for (idx, (disk_path, serial)) in target_disks.iter().enumerate() {
        let disk = confine_scratch_file(disk_path)?;
        let id = format!("target{idx}");
        cmd.arg("-drive")
            .arg(format!(
                "id={id},file={},format=raw,if=none,readonly=off",
                disk.display()
            ))
            .arg("-device")
            .arg(format!("virtio-blk-pci,drive={id},serial={serial}"));
    }

    cmd.arg("-virtfs")
        .arg(format!(
            "local,path={},mount_tag=loam_in,security_model=none,readonly=on",
            in_dir.display()
        ))
        .args(["-device", "virtio-serial-pci", "-chardev"])
        .arg(format!("socket,id=loamrpc,path={}", socket_path.display()))
        .args([
            "-device",
            &format!("virtserialport,chardev=loamrpc,name={RPC_PORT_NAME}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(cmd)
}

fn accept_qemu_stream(
    listener: &UnixListener,
    child: &mut Child,
    stdout_thread: JoinHandle<String>,
    stderr_thread: JoinHandle<String>,
    socket_path: &Path,
) -> Result<(UnixStream, JoinHandle<String>, JoinHandle<String>)> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Ok((stream, stdout_thread, stderr_thread)),
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                if let Some(status) = child.try_wait()? {
                    let out = stdout_thread.join().unwrap_or_default();
                    let err_log = stderr_thread.join().unwrap_or_default();
                    let _ = fs::remove_file(socket_path);
                    bail!(
                        "warm KVM appliance exited early ({status}) before connecting to RPC socket\nstdout:\n{out}\nstderr:\n{err_log}"
                    );
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let out = stdout_thread.join().unwrap_or_default();
                    let err_log = stderr_thread.join().unwrap_or_default();
                    let _ = fs::remove_file(socket_path);
                    bail!(
                        "timed out waiting for warm KVM appliance RPC connection\nstdout:\n{out}\nstderr:\n{err_log}"
                    );
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(socket_path);
                return Err(err).context("accepting warm KVM appliance RPC connection");
            }
        }
    }
}

/// Stages immutable verified locked inputs (`locked-arch`, `locked-rustup`,
/// `vendor-units-baseline.json`, and `workspace/`) for a warm appliance session.
pub fn stage_warm_appliance_inputs(
    lock: &SeedLock,
    verified: &VerifiedSeedCache,
    vendor_baseline: &VendorUnitsBaseline,
    in_dir: &Path,
) -> Result<(String, Vec<LockedPkgSpec>)> {
    let in_dir = ensure_confined_dir(in_dir)?;
    stage_locked_mirror_hardlinks(lock, verified, &in_dir)?;
    write_new_scratch_file(
        &in_dir.join("vendor-units-baseline.json"),
        &serde_json::to_vec(vendor_baseline)?,
    )?;
    stage_workspace_sources(&in_dir.join("workspace"))?;

    let keyring_filename = lock
        .packages
        .iter()
        .find(|p| p.name == lock.arch_archive.keyring_package)
        .map(|p| p.filename.clone())
        .context("keyring package missing from seed lock")?;
    let packages = lock
        .packages
        .iter()
        .map(|p| LockedPkgSpec {
            repo: p.repo.clone(),
            name: p.name.clone(),
            version: p.version.clone(),
            filename: p.filename.clone(),
        })
        .collect();
    Ok((keyring_filename, packages))
}

/// Converts a host-rendered config tree into the bounded inline RPC payload for
/// `AgentRequest::IngestConfig`.
pub fn rendered_config_to_rpc_files(
    rendered: &RenderedConfig,
) -> BTreeMap<String, ConfigFilePayload> {
    rendered
        .files
        .iter()
        .map(|(rel, file)| {
            (
                rel.clone(),
                ConfigFilePayload {
                    mode: file.mode,
                    content_b64: encode_base64(&file.content),
                },
            )
        })
        .collect()
}

/// Stages workspace manifests and member crate trees into a confined scratch
/// directory strictly without following symlinks at the workspace root,
/// manifests, `crates/`, crate roots, or any child entry (S2, R2-3).
pub(crate) fn stage_workspace_sources(dst_ws: &Path) -> Result<()> {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .context("locating workspace root")?;
    let ws_fd = open_nofollow_root_dir(workspace_root)?;
    let dst_ws = ensure_confined_dir(dst_ws)?;
    for file in ["Cargo.toml", "Cargo.lock"] {
        let data = read_nofollow_regular_file(&ws_fd, file)
            .with_context(|| format!("reading workspace {file} without following symlinks"))?;
        write_new_scratch_file(&dst_ws.join(file), &data)?;
    }
    let crates_fd = open_nofollow_child_dir(&ws_fd, "crates")?;
    for member in [
        "loam-core",
        "loam",
        "loam-init",
        "loam-agent",
        "m1-probe-svc",
        "loam-generator",
        "loam-switch",
        "loam-boot",
    ] {
        let member_fd = open_nofollow_child_dir(&crates_fd, member)?;
        let dst_crate = ensure_confined_dir(&dst_ws.join("crates").join(member))?;
        copy_nofollow_crate_tree(&member_fd, &dst_crate)?;
    }
    Ok(())
}

fn open_nofollow_root_dir(root: &Path) -> Result<std::os::fd::OwnedFd> {
    let meta = fs::symlink_metadata(root)
        .with_context(|| format!("lstat workspace root {}", root.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.file_type().is_dir(),
        "workspace root {} must be a real directory (not a symlink)",
        root.display()
    );
    rustix::fs::open(
        root,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .with_context(|| format!("opening workspace root {} with O_NOFOLLOW", root.display()))
}

fn open_nofollow_child_dir(
    parent_fd: &std::os::fd::OwnedFd,
    name: &str,
) -> Result<std::os::fd::OwnedFd> {
    let st = rustix::fs::statat(parent_fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .with_context(|| format!("lstat directory '{name}'"))?;
    let ftype = rustix::fs::FileType::from_raw_mode(st.st_mode);
    ensure!(
        ftype == rustix::fs::FileType::Directory,
        "expected real directory for '{name}', found {ftype:?}"
    );
    rustix::fs::openat(
        parent_fd,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .with_context(|| format!("opening directory '{name}' with O_NOFOLLOW"))
}

fn read_nofollow_regular_file(parent_fd: &std::os::fd::OwnedFd, name: &str) -> Result<Vec<u8>> {
    let fd = rustix::fs::openat(
        parent_fd,
        name,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .with_context(|| format!("opening regular file '{name}' with O_NOFOLLOW"))?;
    let mut file = fs::File::from(fd);
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "expected regular file for '{name}'");
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

fn copy_nofollow_crate_tree(src_dir_fd: &std::os::fd::OwnedFd, dst: &Path) -> Result<()> {
    let dst = ensure_confined_dir(dst)?;
    let dup_fd = rustix::io::fcntl_dupfd_cloexec(src_dir_fd, 0)
        .context("duplicating directory fd for Dir iteration")?;
    let dir = rustix::fs::Dir::new(dup_fd).context("opening Dir iterator on pinned fd")?;
    for entry in dir {
        let entry = entry.context("reading directory entry")?;
        let name_bytes = entry.file_name().to_bytes();
        if name_bytes == b"." || name_bytes == b".." || name_bytes == b"target" {
            continue;
        }
        let name = std::str::from_utf8(name_bytes).context("non-UTF-8 filename in crate tree")?;
        let st = rustix::fs::statat(src_dir_fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .with_context(|| format!("lstat '{name}' in workspace crate tree"))?;
        let ftype = rustix::fs::FileType::from_raw_mode(st.st_mode);
        ensure!(
            ftype != rustix::fs::FileType::Symlink,
            "unexpected symlink inside workspace crate tree: '{name}'"
        );
        let target = dst.join(name);
        if ftype == rustix::fs::FileType::Directory {
            let child_fd = open_nofollow_child_dir(src_dir_fd, name)?;
            copy_nofollow_crate_tree(&child_fd, &target)?;
        } else if ftype == rustix::fs::FileType::RegularFile {
            let bytes = read_nofollow_regular_file(src_dir_fd, name)?;
            write_new_scratch_file(&target, &bytes)?;
        }
    }
    Ok(())
}
