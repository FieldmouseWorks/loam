use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use composefs::fsverity::{Algorithm, FsVerityHashValue, Sha256HashValue};
use composefs::mount::MountOptions;
use composefs::repository::{
    ImageNotFound, IntegrityPolicy, Repository, RepositoryConfig, VerityState,
};
use loam_core::app_ref::validate_confined_rel_path;
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::{
    AgentCounters, AgentPayload, AgentReady, AgentRequest, AgentResponse, ConfigFilePayload,
    LockedPkgSpec, RPC_PORT_NAME, RPC_PROTOCOL_VERSION, decode_base64, encode_base64,
    read_bounded_json_line, write_json_line,
};
use loam_core::seed::{sha256_hex, strip_digest_prefix};
use loam_core::vendor_units::VendorUnitsBaseline;
use rustix::fs::CWD;
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

use crate::compose::{
    assemble_and_finalize_base_usr, ensure_unpacked_rust_toolchain, ingest_dir_to_repo,
    normalize_dir_modes_0755, normalize_epoch0_tree,
};
use crate::finalize::copy_tree;
use crate::install::{handle_install_finalize, handle_install_prepare};
use crate::install_ops::handle_export_store_bundle;
use crate::pack_initrd::{handle_check_closure_negatives, handle_pack_boot_closures};
use crate::tier2::{
    AbiNegativeHelperReq, AbiNegativeHelperResp, AppRefEscapeHelperReq, AppRefEscapeHelperResp,
    BuildAppsHelperReq, BuildAppsHelperResp, Tier2VerifyHelperReq, Tier2VerifyHelperResp,
};

const STORE_MNT: &str = "/mnt/store";
const STORE_REPO: &str = "/mnt/store/repo";
const HELPER_BIN: &str = "/run/loam-agent";

struct DaemonState {
    in_dir: PathBuf,
    cargo_home_ro: PathBuf,
    store_dev: PathBuf,
    store_mounted: bool,
    repo: Option<Arc<Repository<Sha256HashValue>>>,
    rt: tokio::runtime::Runtime,
    counters: AgentCounters,
    seq: u64,
}

impl DaemonState {
    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn require_repo(&self) -> Result<&Arc<Repository<Sha256HashValue>>> {
        self.repo
            .as_ref()
            .context("store is not initialized; call init_or_open_store first")
    }
}

pub fn run_rpc_daemon(in_dir: &Path, cargo_home_ro: &Path, store_dev: &Path) -> Result<()> {
    let port_dev = wait_for_virtio_port(RPC_PORT_NAME, Duration::from_secs(15))?;
    let port = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&port_dev)
        .with_context(|| format!("opening virtio-serial port {}", port_dev.display()))?;
    let mut reader = BufReader::new(port.try_clone().context("cloning virtio port for read")?);
    let mut writer = BufWriter::new(port);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("creating tokio runtime for loam-agent rpc-daemon")?;

    let mut state = DaemonState {
        in_dir: in_dir.to_path_buf(),
        cargo_home_ro: cargo_home_ro.to_path_buf(),
        store_dev: store_dev.to_path_buf(),
        store_mounted: false,
        repo: None,
        rt,
        counters: AgentCounters::default(),
        seq: 0,
    };

    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    write_json_line(
        &mut writer,
        &AgentReady {
            ready: true,
            protocol: RPC_PROTOCOL_VERSION,
            kernel_release,
        },
    )?;

    while let Some(req) = read_bounded_json_line::<_, AgentRequest>(&mut reader)? {
        let is_shutdown = matches!(req, AgentRequest::QuiesceAndShutdown);
        let before = state.counters.clone();
        let resp = match dispatch_request(&mut state, req) {
            Ok(payload) => AgentResponse {
                ok: true,
                error: None,
                error_kind: None,
                delta_counters: state.counters.delta_since(&before),
                total_counters: state.counters.clone(),
                payload: Some(payload),
            },
            Err(TypedRpcError { kind, message }) => AgentResponse {
                ok: false,
                error: Some(message),
                error_kind: kind,
                delta_counters: state.counters.delta_since(&before),
                total_counters: state.counters.clone(),
                payload: None,
            },
        };
        write_json_line(&mut writer, &resp)?;
        if is_shutdown {
            break;
        }
    }

    if state.store_mounted {
        state.repo = None;
        rustix::fs::sync();
        let _ = unmount(STORE_MNT, UnmountFlags::empty());
    }
    Ok(())
}

struct TypedRpcError {
    kind: Option<String>,
    message: String,
}

impl From<anyhow::Error> for TypedRpcError {
    fn from(err: anyhow::Error) -> Self {
        Self {
            kind: None,
            message: format!("{err:#}"),
        }
    }
}

fn dispatch_request(
    state: &mut DaemonState,
    req: AgentRequest,
) -> std::result::Result<AgentPayload, TypedRpcError> {
    match req {
        AgentRequest::InitOrOpenStore { format_if_fresh } => {
            Ok(handle_init_or_open_store(state, format_if_fresh)?)
        }
        AgentRequest::HasVerifiedImage {
            erofs_verity_digest,
        } => Ok(handle_has_verified_image(state, &erofs_verity_digest)?),
        AgentRequest::BuildBase {
            target,
            expected_kernel_release,
            keyring_filename,
            rust_toolchain,
            packages,
            zfs_version,
            zfs_tarball_filename,
            zfs_build_packages,
        } => Ok(handle_build_base(
            state,
            &target,
            &expected_kernel_release,
            &keyring_filename,
            &rust_toolchain,
            &packages,
            &zfs_version,
            &zfs_tarball_filename,
            &zfs_build_packages,
        )?),
        AgentRequest::BuildApps {
            target,
            base_erofs_verity_digest,
            base_abi_id,
            rust_toolchain,
            app_name,
            app_binary_rel,
            source_overrides_b64,
        } => Ok(handle_build_apps(
            state,
            &target,
            &base_erofs_verity_digest,
            &base_abi_id,
            &rust_toolchain,
            &app_name,
            &app_binary_rel,
            &source_overrides_b64,
        )?),
        AgentRequest::IngestConfig { files } => Ok(handle_ingest_config(state, &files)?),
        AgentRequest::VerifyTier2 {
            seed_json_b64,
            expected_seed_sha256,
            pubkey_hex,
            expected_host,
            expected_target,
        } => handle_verify_tier2(
            state,
            seed_json_b64,
            expected_seed_sha256,
            pubkey_hex,
            expected_host,
            expected_target,
        ),
        AgentRequest::CheckAbiNegative {
            base_erofs_verity_digest,
        } => Ok(handle_check_abi_negative(state, &base_erofs_verity_digest)?),
        AgentRequest::CheckAppRefEscape {
            app_name,
            app_binary_rel,
        } => Ok(handle_check_appref_escape(
            state,
            &app_name,
            &app_binary_rel,
        )?),
        AgentRequest::FormatPersistDisk {
            size_mib,
            files_b64,
        } => Ok(handle_format_persist_disk(state, size_mib, &files_b64)?),
        AgentRequest::QuiesceAndShutdown => Ok(handle_quiesce(state)?),
        other => dispatch_m3_request(state, other),
    }
}

fn dispatch_m3_request(
    state: &mut DaemonState,
    req: AgentRequest,
) -> std::result::Result<AgentPayload, TypedRpcError> {
    match req {
        AgentRequest::PackBootClosures {
            base_erofs_verity_digest,
            expected_kernel_release,
            include_rescue_9p,
        } => {
            let repo = state.require_repo()?;
            Ok(handle_pack_boot_closures(
                repo,
                &state.in_dir,
                &base_erofs_verity_digest,
                &expected_kernel_release,
                include_rescue_9p,
            )?)
        }
        AgentRequest::CheckClosureNegatives {
            base_erofs_verity_digest,
            expected_kernel_release,
        } => {
            let repo = state.require_repo()?;
            Ok(handle_check_closure_negatives(
                repo,
                &base_erofs_verity_digest,
                &expected_kernel_release,
            )?)
        }
        AgentRequest::InstallTwoDiskPrepare {
            disk_config_json,
            base_erofs_verity_digest: _,
            expected_kernel_release: _,
            wipe,
        } => Ok(handle_install_prepare(&disk_config_json, wipe)?),
        AgentRequest::InstallTwoDiskFinalize {
            boot_identity_json,
            disk_layout_json,
            seed_json_b64,
            seed_sha256,
            rescue_manifest_json_b64,
            vmlinuz_sha256,
            prod_initrd_sha256,
            rescue_initrd_sha256,
            machine_id,
        } => {
            let source_repo = open_readonly_source_repo()?;
            Ok(handle_install_finalize(
                &state.in_dir,
                &source_repo,
                &boot_identity_json,
                &disk_layout_json,
                &seed_json_b64,
                &seed_sha256,
                &rescue_manifest_json_b64,
                &vmlinuz_sha256,
                &prod_initrd_sha256,
                &rescue_initrd_sha256,
                &machine_id,
            )?)
        }
        AgentRequest::ExportStoreBundle {
            erofs_verity_digests,
            dest_tar_name,
        } => {
            let repo = state.require_repo()?;
            Ok(handle_export_store_bundle(
                repo,
                &erofs_verity_digests,
                &dest_tar_name,
            )?)
        }
        _ => unreachable!("non-M3 requests dispatched by dispatch_request"),
    }
}

fn open_readonly_source_repo() -> Result<Repository<Sha256HashValue>> {
    let mut repo = Repository::<Sha256HashValue>::open_path(CWD, STORE_REPO)
        .context("opening read-only source composefs repository at /mnt/store/repo")?;
    repo.require_verity()?;
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))?;
    Ok(repo)
}

fn handle_init_or_open_store(
    state: &mut DaemonState,
    format_if_fresh: bool,
) -> Result<AgentPayload> {
    if state.store_mounted && state.repo.is_some() {
        state.require_repo()?.require_verity()?;
        return Ok(AgentPayload::StoreReady {
            formatted: false,
            verity_verified: true,
        });
    }

    let formatted = if format_if_fresh {
        ensure!(
            is_block_device_zeroed(&state.store_dev)?,
            "refusing to format non-blank store device {} even with format_if_fresh=true",
            state.store_dev.display()
        );
        let mkfs = Command::new("/usr/bin/mke2fs")
            .args(["-t", "ext4", "-O", "verity", "-b", "4096", "-F"])
            .arg(&state.store_dev)
            .output()
            .context("running mke2fs -t ext4 -O verity")?;
        ensure!(
            mkfs.status.success(),
            "mke2fs failed ({}): {}",
            mkfs.status,
            String::from_utf8_lossy(&mkfs.stderr)
        );
        true
    } else {
        false
    };

    fs::create_dir_all(STORE_MNT)?;
    mount(
        &state.store_dev,
        STORE_MNT,
        "ext4",
        MountFlags::empty(),
        None,
    )
    .with_context(|| format!("mounting {}", state.store_dev.display()))?;
    state.store_mounted = true;

    let mut repo = if formatted {
        let (r, created) = Repository::<Sha256HashValue>::init_path(
            CWD,
            STORE_REPO,
            RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()),
        )
        .context("initializing fresh composefs repository")?;
        ensure!(created, "expected newly formatted composefs repository");
        r
    } else {
        Repository::<Sha256HashValue>::open_path(CWD, STORE_REPO)
            .context("opening existing composefs repository")?
    };

    repo.require_verity()
        .context("store composefs repository failed require_verity()")?;
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))
        .context("setting Explicit(VerityState::Enabled) on store repository")?;
    state.repo = Some(Arc::new(repo));

    Ok(AgentPayload::StoreReady {
        formatted,
        verity_verified: true,
    })
}

fn handle_has_verified_image(
    state: &mut DaemonState,
    erofs_verity_digest: &str,
) -> Result<AgentPayload> {
    let hex = strip_digest_prefix(erofs_verity_digest, "fsverity-sha256:")?;
    let expected = Sha256HashValue::from_hex(hex)
        .with_context(|| format!("parsing fsverity hex digest '{hex}'"))?;
    let repo = state.require_repo()?;
    repo.require_verity()?;

    match repo.mount_digest(&expected, &MountOptions::default()) {
        Ok(_fd) => Ok(AgentPayload::HasVerifiedImage {
            present: true,
            verified: true,
        }),
        Err(err) if err.downcast_ref::<ImageNotFound>().is_some() => {
            Ok(AgentPayload::HasVerifiedImage {
                present: false,
                verified: false,
            })
        }
        Err(err) => Err(err).with_context(|| {
            format!("verifying cached image {erofs_verity_digest} failed integrity check")
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_build_base(
    state: &mut DaemonState,
    target: &str,
    expected_kernel_release: &str,
    keyring_filename: &str,
    rust_toolchain: &str,
    packages: &[LockedPkgSpec],
    zfs_version: &str,
    zfs_tarball_filename: &str,
    zfs_build_packages: &[LockedPkgSpec],
) -> Result<AgentPayload> {
    let repo = Arc::clone(state.require_repo()?);
    let baseline_bytes = fs::read(state.in_dir.join("vendor-units-baseline.json"))
        .context("reading vendor-units-baseline.json")?;
    let vendor_baseline: VendorUnitsBaseline =
        serde_json::from_slice(&baseline_bytes).context("parsing vendor-units-baseline.json")?;
    vendor_baseline.validate()?;

    let seq = state.next_seq();
    let work = PathBuf::from(format!("/var/tmp/loam-base-work-{seq}"));
    let base_root = work.join("base-root");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&base_root)?;

    let build_res = (|| -> Result<AgentPayload> {
        let finalize = assemble_and_finalize_base_usr(
            &base_root,
            &state.in_dir,
            &state.cargo_home_ro,
            &work,
            expected_kernel_release,
            rust_toolchain,
            keyring_filename,
            packages,
            zfs_version,
            zfs_tarball_filename,
            zfs_build_packages,
            &vendor_baseline,
            &mut state.counters.pacman_invocations,
            &mut state.counters.cargo_invocations,
        )?;
        state.counters.base_ingest_invocations += 1;
        let base_digest = state
            .rt
            .block_on(ingest_dir_to_repo(&repo, &base_root.join("usr")))?;
        let base_erofs_verity_digest = format!("fsverity-sha256:{}", base_digest.to_hex());
        let abi_payload = to_jcs_bytes(&serde_json::json!({
            "base_erofs_verity_digest": base_erofs_verity_digest,
            "target": target,
        }))?;
        let base_abi_id = format!("sha256:{}", sha256_hex(&abi_payload));
        Ok(AgentPayload::BaseBuilt {
            base_erofs_verity_digest,
            base_abi_id,
            finalize,
        })
    })();

    let _ = fs::remove_dir_all(&work);
    build_res
}

#[allow(clippy::too_many_arguments)]
fn handle_build_apps(
    state: &mut DaemonState,
    target: &str,
    base_erofs_verity_digest: &str,
    base_abi_id: &str,
    rust_toolchain: &str,
    app_name: &str,
    app_binary_rel: &str,
    source_overrides_b64: &BTreeMap<String, String>,
) -> Result<AgentPayload> {
    let repo = Arc::clone(state.require_repo()?);
    let expected_abi_payload = to_jcs_bytes(&serde_json::json!({
        "base_erofs_verity_digest": base_erofs_verity_digest,
        "target": target,
    }))?;
    let expected_abi_id = format!("sha256:{}", sha256_hex(&expected_abi_payload));
    ensure!(
        base_abi_id == expected_abi_id,
        "base_abi_id '{base_abi_id}' != recomputed '{expected_abi_id}'"
    );

    let app_root_rel = validate_confined_rel_path(app_name, "app_name")?;
    let app_bin_rel = validate_confined_rel_path(app_binary_rel, "app_binary_rel")?;

    let tc_dir = PathBuf::from(format!("/var/tmp/loam-toolchain/{rust_toolchain}"));
    let unpack_dir = PathBuf::from(format!("/var/tmp/loam-tc-unpack-{}", state.next_seq()));
    ensure_unpacked_rust_toolchain(
        rust_toolchain,
        &state.in_dir.join("locked-rustup"),
        &tc_dir,
        &unpack_dir,
    )?;

    let seq = state.next_seq();
    let work = PathBuf::from(format!("/var/tmp/loam-apps-work-{seq}"));
    let _ = fs::remove_dir_all(&work);
    let ws_dir = work.join("workspace");
    let target_dir = work.join("target-apps");
    let out_bin = work.join("m1-probe-svc");
    let req_file = work.join("build-apps-req.json");

    let build_res = (|| -> Result<AgentPayload> {
        copy_tree(&state.in_dir.join("workspace"), &ws_dir)
            .context("staging workspace copy for app build")?;
        let overrides_applied = apply_app_source_overrides(&ws_dir, source_overrides_b64)?;

        let helper_req = BuildAppsHelperReq {
            store_repo: PathBuf::from(STORE_REPO),
            base_erofs_verity_digest: base_erofs_verity_digest.to_string(),
            toolchain_dir: tc_dir,
            cargo_home_ro: state.cargo_home_ro.clone(),
            workspace_dir: ws_dir,
            target_dir,
            output_bin: out_bin.clone(),
        };
        fs::write(&req_file, serde_json::to_vec(&helper_req)?)?;
        let helper_resp: BuildAppsHelperResp = run_unshared_helper("build-apps-helper", &req_file)?;
        state.counters.cargo_invocations += helper_resp.cargo_invocations;

        let apps_root = work.join("apps-root");
        let probe_dst = apps_root.join(&app_root_rel).join(&app_bin_rel);
        fs::create_dir_all(probe_dst.parent().context("probe binary parent")?)?;
        fs::copy(&out_bin, &probe_dst)?;
        fs::set_permissions(&probe_dst, fs::Permissions::from_mode(0o755))?;
        normalize_epoch0_tree(&apps_root)?;

        state.counters.apps_ingest_invocations += 1;
        let apps_digest = state.rt.block_on(ingest_dir_to_repo(&repo, &apps_root))?;
        Ok(AgentPayload::AppsBuilt {
            apps_erofs_verity_digest: format!("fsverity-sha256:{}", apps_digest.to_hex()),
            requires_base: base_abi_id.to_string(),
            m1_probe_elf_interp: helper_resp.elf_interp,
            m1_probe_needed: helper_resp.needed,
            m1_probe_verneed_count: helper_resp.verneed_count,
            source_overrides_applied: overrides_applied,
        })
    })();

    let _ = fs::remove_dir_all(&work);
    build_res
}

fn apply_app_source_overrides(
    ws_dir: &Path,
    overrides_b64: &BTreeMap<String, String>,
) -> Result<usize> {
    let mut applied = 0usize;
    for (rel, b64) in overrides_b64 {
        let confined = validate_confined_rel_path(rel, "source_override_path")?;
        let rel_str = confined.to_string_lossy();
        ensure!(
            rel_str.starts_with("crates/m1-probe-svc/src/") && rel_str.ends_with(".rs"),
            "app source override '{rel_str}' must target crates/m1-probe-svc/src/*.rs"
        );
        let bytes = decode_base64(b64)?;
        let dst = ws_dir.join(&confined);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dst, &bytes)?;
        applied += 1;
    }
    Ok(applied)
}

fn handle_ingest_config(
    state: &mut DaemonState,
    files: &BTreeMap<String, ConfigFilePayload>,
) -> Result<AgentPayload> {
    ensure!(!files.is_empty(), "config tree cannot be empty");
    let repo = Arc::clone(state.require_repo()?);
    let seq = state.next_seq();
    let cfg_root = PathBuf::from(format!("/tmp/loam-cfg-{seq}"));
    let _ = fs::remove_dir_all(&cfg_root);
    fs::create_dir_all(&cfg_root)?;

    let ingest_res = (|| -> Result<AgentPayload> {
        for (rel, spec) in files {
            let confined = validate_confined_rel_path(rel, "config_file")?;
            ensure!(
                (spec.mode & !0o777) == 0,
                "config file '{rel}' has forbidden mode bits {:o}",
                spec.mode
            );
            let bytes = decode_base64(&spec.content_b64)?;
            let dst = cfg_root.join(&confined);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dst, &bytes)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(spec.mode))?;
        }
        normalize_dir_modes_0755(&cfg_root)?;
        normalize_epoch0_tree(&cfg_root)?;

        state.counters.config_ingest_invocations += 1;
        let digest = state.rt.block_on(ingest_dir_to_repo(&repo, &cfg_root))?;
        Ok(AgentPayload::ConfigIngested {
            config_erofs_verity_digest: format!("fsverity-sha256:{}", digest.to_hex()),
            file_count: files.len(),
        })
    })();

    let _ = fs::remove_dir_all(&cfg_root);
    ingest_res
}

fn handle_verify_tier2(
    state: &mut DaemonState,
    seed_json_b64: String,
    expected_seed_sha256: String,
    pubkey_hex: String,
    expected_host: String,
    expected_target: String,
) -> std::result::Result<AgentPayload, TypedRpcError> {
    let _ = state.require_repo()?;
    let seq = state.next_seq();
    let req_file = PathBuf::from(format!("/tmp/loam-t2-req-{seq}.json"));
    let helper_req = Tier2VerifyHelperReq {
        store_repo: PathBuf::from(STORE_REPO),
        seed_json_b64,
        expected_seed_sha256,
        pubkey_hex,
        expected_host,
        expected_target,
    };
    fs::write(
        &req_file,
        serde_json::to_vec(&helper_req).map_err(anyhow::Error::from)?,
    )
    .map_err(anyhow::Error::from)?;
    state.counters.tier2_verify_invocations += 1;
    let res = run_unshared_helper::<Tier2VerifyHelperResp>("tier2-verify-helper", &req_file);
    let _ = fs::remove_file(&req_file);
    let helper = res?;
    if !helper.ok {
        return Err(TypedRpcError {
            kind: helper.error_kind,
            message: helper
                .error
                .unwrap_or_else(|| "Tier 2 verification failed".to_string()),
        });
    }
    Ok(AgentPayload::Tier2Verified {
        seed_sha256: helper.seed_sha256.unwrap_or_default(),
        base_mount_ok: helper.base_mount_ok,
        apps_mount_ok: helper.apps_mount_ok,
        config_mount_ok: helper.config_mount_ok,
        resolved_exec: helper.resolved_exec.unwrap_or_default(),
        probe_response_raw: helper.probe_response_raw.unwrap_or_default(),
        probe_message: helper.probe_message.unwrap_or_default(),
        boot_json_runners: helper.boot_json_runners,
        health_probe_ok: helper.health_probe_ok,
    })
}

fn handle_check_abi_negative(
    state: &mut DaemonState,
    base_erofs_verity_digest: &str,
) -> Result<AgentPayload> {
    let _ = state.require_repo()?;
    let seq = state.next_seq();
    let req_file = PathBuf::from(format!("/tmp/loam-abineg-req-{seq}.json"));
    let helper_req = AbiNegativeHelperReq {
        store_repo: PathBuf::from(STORE_REPO),
        base_erofs_verity_digest: base_erofs_verity_digest.to_string(),
    };
    fs::write(&req_file, serde_json::to_vec(&helper_req)?)?;
    let res = run_unshared_helper::<AbiNegativeHelperResp>("abi-negative-helper", &req_file);
    let _ = fs::remove_file(&req_file);
    let resp = res?;
    Ok(AgentPayload::AbiNegativeChecked {
        rejected: resp.rejected,
        detail: resp.detail,
    })
}

fn handle_check_appref_escape(
    state: &mut DaemonState,
    app_name: &str,
    app_binary_rel: &str,
) -> Result<AgentPayload> {
    let repo = Arc::clone(state.require_repo()?);
    let app_root_rel = validate_confined_rel_path(app_name, "app_name")?;
    let app_bin_rel = validate_confined_rel_path(app_binary_rel, "app_binary_rel")?;

    let seq = state.next_seq();
    let work = PathBuf::from(format!("/tmp/loam-escape-work-{seq}"));
    let _ = fs::remove_dir_all(&work);
    let apps_root = work.join("apps-root");
    let link_dst = apps_root.join(&app_root_rel).join(&app_bin_rel);
    fs::create_dir_all(link_dst.parent().context("escape symlink parent")?)?;
    // Use an absolute existing target independent of app_binary_rel nesting depth (S4).
    symlink("/usr/bin/id", &link_dst)?;
    normalize_epoch0_tree(&apps_root)?;

    let res = (|| -> Result<AgentPayload> {
        let digest = state.rt.block_on(ingest_dir_to_repo(&repo, &apps_root))?;
        let req_file = work.join("escape-req.json");
        let helper_req = AppRefEscapeHelperReq {
            store_repo: PathBuf::from(STORE_REPO),
            apps_erofs_verity_digest: format!("fsverity-sha256:{}", digest.to_hex()),
            app_name: app_name.to_string(),
            app_binary_rel: app_binary_rel.to_string(),
        };
        fs::write(&req_file, serde_json::to_vec(&helper_req)?)?;
        let resp: AppRefEscapeHelperResp = run_unshared_helper("appref-escape-helper", &req_file)?;
        Ok(AgentPayload::AppRefEscapeChecked {
            rejected: resp.rejected,
            detail: resp.detail,
        })
    })();

    let _ = fs::remove_dir_all(&work);
    res
}

fn handle_format_persist_disk(
    state: &mut DaemonState,
    size_mib: u32,
    files_b64: &BTreeMap<String, String>,
) -> Result<AgentPayload> {
    ensure!(
        (4..=128).contains(&size_mib),
        "persist disk size_mib {size_mib} out of allowed bounds 4..=128"
    );
    state.seq += 1;
    let work = PathBuf::from(format!("/tmp/loam-persist-{}", state.seq));
    let stage = work.join("root");
    let img_path = work.join("persist.ext4");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&stage)?;

    let res = (|| -> Result<AgentPayload> {
        let mut count = 0usize;
        for (rel, b64) in files_b64 {
            let trimmed = rel.trim_start_matches('/');
            ensure!(
                !trimmed.is_empty()
                    && !trimmed.contains('\0')
                    && trimmed
                        .split('/')
                        .all(|s| !s.is_empty() && s != "." && s != ".."),
                "unsafe persist file path '{rel}'"
            );
            let bytes =
                decode_base64(b64).with_context(|| format!("decoding persist file '{rel}'"))?;
            let dst = stage.join(trimmed);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dst, bytes)?;
            let file_mode = if trimmed.starts_with("var/lib/loam/seeds/") {
                0o444
            } else {
                0o644
            };
            fs::set_permissions(&dst, fs::Permissions::from_mode(file_mode))?;
            count += 1;
        }
        normalize_dir_modes_0755(&stage)?;
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o755))?;

        let file =
            File::create(&img_path).with_context(|| format!("creating {}", img_path.display()))?;
        file.set_len(u64::from(size_mib) * 1024 * 1024)
            .context("sizing persist ext4 image")?;
        drop(file);

        let out = Command::new("/usr/bin/mke2fs")
            .args(["-t", "ext4", "-b", "4096", "-F", "-d"])
            .arg(&stage)
            .arg(&img_path)
            .output()
            .context("running /usr/bin/mke2fs for persist disk")?;
        ensure!(
            out.status.success(),
            "mke2fs persist disk failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );

        let raw = fs::read(&img_path).context("reading formatted persist.ext4")?;
        let compressed =
            zstd::stream::encode_all(raw.as_slice(), 3).context("zstd-compressing persist.ext4")?;
        Ok(AgentPayload::PersistDiskFormatted {
            ext4_zstd_b64: encode_base64(&compressed),
            file_count: count,
        })
    })();

    let _ = fs::remove_dir_all(&work);
    res
}

fn handle_quiesce(state: &mut DaemonState) -> Result<AgentPayload> {
    state.repo = None;
    rustix::fs::sync();
    let unmounted = if state.store_mounted {
        unmount(STORE_MNT, UnmountFlags::empty()).context("unmounting /mnt/store on quiesce")?;
        state.store_mounted = false;
        true
    } else {
        false
    };
    Ok(AgentPayload::Quiesced { unmounted })
}

fn run_unshared_helper<T: for<'de> serde::Deserialize<'de>>(
    helper_mode: &str,
    req_file: &Path,
) -> Result<T> {
    let out = Command::new("/usr/bin/unshare")
        .args([
            "--mount",
            "--propagation",
            "private",
            "--",
            HELPER_BIN,
            helper_mode,
        ])
        .arg(req_file)
        .env("LOAM_BUILDER_GUEST", "1")
        .env("PATH", "/usr/bin:/usr/sbin")
        .output()
        .with_context(|| format!("spawning unshared {helper_mode}"))?;
    ensure!(
        out.status.success(),
        "{helper_mode} exited non-zero ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last_line = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .with_context(|| format!("{helper_mode} produced empty stdout"))?;
    serde_json::from_str(last_line)
        .with_context(|| format!("parsing {helper_mode} JSON output: {last_line}"))
}

fn wait_for_virtio_port(expected_name: &str, timeout: Duration) -> Result<PathBuf> {
    let deadline = Instant::now() + timeout;
    let sys_dir = Path::new("/sys/class/virtio-ports");
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(sys_dir) {
            for entry in entries.flatten() {
                let name_path = entry.path().join("name");
                if let Ok(name) = fs::read_to_string(&name_path)
                    && name.trim() == expected_name
                {
                    let dev_path = Path::new("/dev").join(entry.file_name());
                    if dev_path.exists() {
                        return Ok(dev_path);
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    bail!(
        "timed out waiting for virtio-serial port '{expected_name}' under /sys/class/virtio-ports"
    )
}

fn is_block_device_zeroed(dev: &Path) -> Result<bool> {
    let mut file = OpenOptions::new()
        .read(true)
        .open(dev)
        .with_context(|| format!("opening block device {}", dev.display()))?;
    let mut buf = vec![0u8; 64 * 1024];
    file.read_exact(&mut buf)
        .with_context(|| format!("reading first 64 KiB of {}", dev.display()))?;
    Ok(buf.iter().all(|&b| b == 0))
}
