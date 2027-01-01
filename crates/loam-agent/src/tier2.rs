use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::mount::{MountOptions, mount_at};
use composefs::repository::{IntegrityPolicy, Repository, VerityState};
use loam_core::app_ref::{AppEntry, AppRef};
use loam_core::rpc::decode_base64;
use loam_core::seed::{SeedManifest, TrustExpectation, strip_digest_prefix, verify_seed};
use loam_core::systemd::{validate_service_message, validate_unit_name};
use loam_core::units_manifest::{
    ManagedUnitExec, UnitsManifest, validate_strict_runtime_socket_or_path,
};
use rustix::fs::CWD;
use rustix::mount::{MountFlags, mount};
use serde::{Deserialize, Serialize};

use crate::compose::run_chroot_cargo_build;
use crate::elf_abi::{verify_elf_abi_in_base, verify_elf_verneed_in_base};
use crate::finalize::copy_tree;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tier2VerifyHelperReq {
    pub store_repo: PathBuf,
    pub seed_json_b64: String,
    pub expected_seed_sha256: String,
    pub pubkey_hex: String,
    pub expected_host: String,
    pub expected_target: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tier2VerifyHelperResp {
    pub ok: bool,
    pub error_kind: Option<String>,
    pub error: Option<String>,
    pub seed_sha256: Option<String>,
    pub base_mount_ok: bool,
    pub apps_mount_ok: bool,
    pub config_mount_ok: bool,
    pub resolved_exec: Option<String>,
    pub probe_response_raw: Option<String>,
    pub probe_message: Option<String>,
    pub boot_json_runners: usize,
    pub health_probe_ok: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuildAppsHelperReq {
    pub store_repo: PathBuf,
    pub base_erofs_verity_digest: String,
    pub toolchain_dir: PathBuf,
    pub cargo_home_ro: PathBuf,
    pub workspace_dir: PathBuf,
    pub target_dir: PathBuf,
    pub output_bin: PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuildAppsHelperResp {
    pub elf_interp: String,
    pub needed: Vec<String>,
    pub verneed_count: usize,
    pub cargo_invocations: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AbiNegativeHelperReq {
    pub store_repo: PathBuf,
    pub base_erofs_verity_digest: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AbiNegativeHelperResp {
    pub rejected: bool,
    pub detail: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppRefEscapeHelperReq {
    pub store_repo: PathBuf,
    pub apps_erofs_verity_digest: String,
    pub app_name: String,
    pub app_binary_rel: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppRefEscapeHelperResp {
    pub rejected: bool,
    pub detail: String,
}

struct ProbeUnitParams {
    unit_name: String,
    app_ref: AppRef,
    socket: String,
    message: String,
}

fn extract_probe_unit_params(units_manifest: &UnitsManifest) -> Result<ProbeUnitParams> {
    let unit = units_manifest
        .units
        .iter()
        .find(|u| u.name == "m1-probe.service" && !u.inert)
        .context("units-manifest.json missing active m1-probe.service")?;
    let Some(ManagedUnitExec::AppRef { app_ref, args }) = &unit.exec else {
        bail!("m1-probe.service in units-manifest.json must use AppRef exec");
    };
    let mut socket = None;
    let mut message = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => socket = iter.next().cloned(),
            "--message" => message = iter.next().cloned(),
            _ => {}
        }
    }
    Ok(ProbeUnitParams {
        unit_name: unit.name.clone(),
        app_ref: app_ref.clone(),
        socket: socket.context("m1-probe.service args missing --socket")?,
        message: message.context("m1-probe.service args missing --message")?,
    })
}

#[derive(Debug, Deserialize)]
struct BootJson {
    runners: Vec<String>,
}

/// Executes inside a private Linux mount namespace (`unshare --mount --propagation private`).
/// Verifies `seed.json`, asserts `repo.require_verity()` + `Explicit(Enabled)`,
/// mounts all 3 verified composefs products, resolves confined `AppRef`, runs
/// the live `m1-probe-svc` daemon + query probe inside the chroot, and emits JSON.
pub fn run_tier2_verify_helper(req_path: &Path) -> Result<()> {
    let raw = fs::read(req_path).with_context(|| format!("reading {}", req_path.display()))?;
    let req: Tier2VerifyHelperReq =
        serde_json::from_slice(&raw).context("parsing Tier2VerifyHelperReq")?;
    let resp = match execute_tier2_verify(&req) {
        Ok(ok_resp) => ok_resp,
        Err((kind, msg)) => Tier2VerifyHelperResp {
            ok: false,
            error_kind: Some(kind.to_string()),
            error: Some(msg),
            seed_sha256: None,
            base_mount_ok: false,
            apps_mount_ok: false,
            config_mount_ok: false,
            resolved_exec: None,
            probe_response_raw: None,
            probe_message: None,
            boot_json_runners: 0,
            health_probe_ok: false,
        },
    };
    println!("{}", serde_json::to_string(&resp)?);
    Ok(())
}

fn execute_tier2_verify(
    req: &Tier2VerifyHelperReq,
) -> std::result::Result<Tier2VerifyHelperResp, (&'static str, String)> {
    let seed_bytes =
        decode_base64(&req.seed_json_b64).map_err(|e| ("invalid_request", format!("{e:#}")))?;
    let pk_vec = hex::decode(&req.pubkey_hex).map_err(|e| ("invalid_request", format!("{e}")))?;
    let pubkey: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| ("invalid_request", "pubkey must be 32 bytes".to_string()))?;
    let expectation = TrustExpectation {
        host: req.expected_host.clone(),
        target: req.expected_target.clone(),
    };
    let manifest = verify_seed(
        &seed_bytes,
        &req.expected_seed_sha256,
        &pubkey,
        &expectation,
        None,
    )
    .map_err(|e| (e.kind(), e.to_string()))?;

    let repo = open_verified_repo(&req.store_repo).map_err(|e| ("open_repo", format!("{e:#}")))?;

    let base_hex = strip_digest_prefix(
        &manifest.products.base.erofs_verity_digest,
        "fsverity-sha256:",
    )
    .map_err(|e| ("bad_digest", format!("{e:#}")))?;
    let apps_hex = strip_digest_prefix(
        &manifest.products.apps.erofs_verity_digest,
        "fsverity-sha256:",
    )
    .map_err(|e| ("bad_digest", format!("{e:#}")))?;
    let config_hex = strip_digest_prefix(
        &manifest.products.config.erofs_verity_digest,
        "fsverity-sha256:",
    )
    .map_err(|e| ("bad_digest", format!("{e:#}")))?;

    let root = PathBuf::from(format!("/tmp/loam-t2-root-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let usr_dst = root.join("usr");
    let apps_dst = root.join("opt/loam/apps").join(apps_hex);
    let cfg_dst = root.join("opt/loam/configs").join(config_hex);
    for dir in [&usr_dst, &apps_dst, &cfg_dst] {
        fs::create_dir_all(dir).map_err(|e| ("prepare_root", format!("{e}")))?;
    }

    mount_verified_digest(&repo, base_hex, &usr_dst)
        .map_err(|e| ("mount_base", format!("{e:#}")))?;
    mount_verified_digest(&repo, apps_hex, &apps_dst)
        .map_err(|e| ("mount_apps", format!("{e:#}")))?;
    mount_verified_digest(&repo, config_hex, &cfg_dst)
        .map_err(|e| ("mount_config", format!("{e:#}")))?;

    verify_overlay_verity_mount(&usr_dst).map_err(|e| ("verify_mount_base", format!("{e:#}")))?;
    verify_overlay_verity_mount(&apps_dst).map_err(|e| ("verify_mount_apps", format!("{e:#}")))?;
    verify_overlay_verity_mount(&cfg_dst).map_err(|e| ("verify_mount_config", format!("{e:#}")))?;

    prepare_merged_usr_chroot(&root, &usr_dst).map_err(|e| ("prepare_chroot", format!("{e:#}")))?;

    let (resolved_exec, probe_raw, probe_msg, runners, health_ok) =
        run_narrow_probe(&manifest, &root, &apps_dst, &cfg_dst)
            .map_err(|e| ("narrow_probe", format!("{e:#}")))?;

    Ok(Tier2VerifyHelperResp {
        ok: true,
        error_kind: None,
        error: None,
        seed_sha256: Some(req.expected_seed_sha256.clone()),
        base_mount_ok: true,
        apps_mount_ok: true,
        config_mount_ok: true,
        resolved_exec: Some(resolved_exec),
        probe_response_raw: Some(probe_raw),
        probe_message: Some(probe_msg),
        boot_json_runners: runners,
        health_probe_ok: health_ok,
    })
}

fn query_probe_daemon_in_chroot(
    root: &Path,
    chroot_exec: &str,
    svc: &ProbeUnitParams,
) -> Result<String> {
    let host_sock = root.join(svc.socket.trim_start_matches('/'));
    if let Some(parent) = host_sock.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut server = Command::new("/usr/bin/chroot")
        .arg(root)
        .arg(chroot_exec)
        .arg("--socket")
        .arg(&svc.socket)
        .arg("--message")
        .arg(&svc.message)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning verified {chroot_exec} inside Tier 2 chroot"))?;

    let probe_result = (|| -> Result<String> {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !host_sock.exists() {
            if let Some(st) = server.try_wait()? {
                bail!("m1-probe-svc exited prematurely ({st}) before creating socket");
            }
            ensure!(
                Instant::now() < deadline,
                "timed out waiting for Tier 2 m1-probe socket {}",
                svc.socket
            );
            thread::sleep(Duration::from_millis(3));
        }

        let query_out = Command::new("/usr/bin/chroot")
            .arg(root)
            .arg(chroot_exec)
            .arg("--query")
            .arg(&svc.socket)
            .output()
            .context("running verified m1-probe-svc --query inside Tier 2 chroot")?;
        ensure!(
            query_out.status.success(),
            "Tier 2 m1-probe-svc --query failed ({}): {}",
            query_out.status,
            String::from_utf8_lossy(&query_out.stderr)
        );
        Ok(String::from_utf8_lossy(&query_out.stdout)
            .trim()
            .to_string())
    })();

    let _ = server.kill();
    let _ = server.wait();
    probe_result
}

fn run_narrow_probe(
    manifest: &SeedManifest,
    root: &Path,
    apps_dst: &Path,
    cfg_dst: &Path,
) -> Result<(String, String, String, usize, bool)> {
    let units_raw = fs::read(cfg_dst.join("units-manifest.json"))
        .context("reading units-manifest.json from verified config mount")?;
    let units_manifest: UnitsManifest =
        serde_json::from_slice(&units_raw).context("parsing verified units-manifest.json")?;
    let svc = extract_probe_unit_params(&units_manifest)?;
    validate_unit_name(&svc.unit_name)?;
    validate_strict_runtime_socket_or_path(&svc.socket)?;
    validate_service_message(&svc.message)?;

    let boot_raw = fs::read(cfg_dst.join("boot.json"))
        .context("reading boot.json from verified config mount")?;
    let boot: BootJson = serde_json::from_slice(&boot_raw).context("parsing verified boot.json")?;

    let health_raw = fs::read(cfg_dst.join("health.d/m1-probe.json"))
        .context("reading health.d/m1-probe.json from verified config mount")?;
    let health_val: serde_json::Value =
        serde_json::from_slice(&health_raw).context("parsing verified health.d/m1-probe.json")?;
    let health_ok = health_val.get("unit").and_then(serde_json::Value::as_str)
        == Some(svc.unit_name.as_str())
        && health_val.get("socket").and_then(serde_json::Value::as_str)
            == Some(svc.socket.as_str());
    ensure!(
        health_ok,
        "verified health.d/m1-probe.json did not match units-manifest.json"
    );

    let app_entry = manifest
        .products
        .apps
        .entries
        .get(&svc.app_ref.app)
        .with_context(|| format!("signed seed missing app entry '{}'", svc.app_ref.app))?;
    let resolved_host = svc.app_ref.resolve_on_mounted_root(apps_dst, app_entry)?;
    let chroot_rel = resolved_host
        .strip_prefix(root)
        .context("resolved AppRef path escaped chroot root")?;
    let chroot_exec = format!("/{}", chroot_rel.display());

    let raw_response = query_probe_daemon_in_chroot(root, &chroot_exec, &svc)?;
    let parsed: serde_json::Value = serde_json::from_str(&raw_response)
        .with_context(|| format!("parsing Tier 2 probe response JSON: {raw_response}"))?;
    ensure!(
        parsed.get("service").and_then(serde_json::Value::as_str) == Some("m1-probe-svc"),
        "Tier 2 probe response service mismatch: {raw_response}"
    );
    let got_msg = parsed
        .get("message")
        .and_then(serde_json::Value::as_str)
        .context("Tier 2 probe response missing string message")?
        .to_string();
    ensure!(
        got_msg == svc.message,
        "Tier 2 probe message '{got_msg}' != config message '{}'",
        svc.message
    );

    Ok((chroot_exec, raw_response, got_msg, boot.runners.len(), true))
}

/// Executes inside a private Linux mount namespace (`unshare --mount --propagation private`).
/// Mounts the verified read-only `base` composefs EROFS image at `/usr`, compiles
/// `m1-probe-svc` offline via `cargo`, runs full ELF/ldd/VERNEED ABI checks
/// against the verified base, and writes the built binary to `req.output_bin`.
pub fn run_build_apps_helper(req_path: &Path) -> Result<()> {
    let raw = fs::read(req_path).with_context(|| format!("reading {}", req_path.display()))?;
    let req: BuildAppsHelperReq =
        serde_json::from_slice(&raw).context("parsing BuildAppsHelperReq")?;

    let repo = open_verified_repo(&req.store_repo)?;
    let base_hex = strip_digest_prefix(&req.base_erofs_verity_digest, "fsverity-sha256:")?;

    let root = PathBuf::from(format!("/tmp/loam-appbuild-root-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let usr_dst = root.join("usr");
    fs::create_dir_all(&usr_dst)?;
    mount_verified_digest(&repo, base_hex, &usr_dst)?;
    verify_overlay_verity_mount(&usr_dst)?;
    prepare_merged_usr_chroot(&root, &usr_dst)?;

    let work = PathBuf::from(format!("/tmp/loam-appbuild-ch-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let ch_dir = work.join("cargo-home");
    fs::create_dir_all(ch_dir.join("registry/src"))?;
    fs::create_dir_all(ch_dir.join("registry/cache"))?;
    fs::create_dir_all(&req.target_dir)?;
    copy_tree(
        &req.cargo_home_ro.join("registry/index"),
        &ch_dir.join("registry/index"),
    )
    .context("staging writable cargo registry index")?;

    let mnt_base = root.join("mnt/loam-build");
    let cache_reg = req.cargo_home_ro.join("registry/cache");
    let sub_mounts = [
        ("tc", req.toolchain_dir.as_path(), true),
        ("cargo-home", ch_dir.as_path(), false),
        ("cargo-home/registry/cache", cache_reg.as_path(), true),
        ("src", req.workspace_dir.as_path(), true),
        ("target", req.target_dir.as_path(), false),
    ];
    let mut cargo_invocations = 0u64;
    let (elf_interp, needed, verneed_count) =
        run_chroot_cargo_build(&root, &mnt_base, &sub_mounts, &mut cargo_invocations)?;

    let built_bin = req.target_dir.join("release/m1-probe-svc");
    ensure!(
        built_bin.is_file(),
        "built m1-probe-svc missing at {}",
        built_bin.display()
    );
    if let Some(parent) = req.output_bin.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(&built_bin, &req.output_bin)?;
    fs::set_permissions(&req.output_bin, fs::Permissions::from_mode(0o755))?;
    let _ = fs::remove_dir_all(&work);

    let resp = BuildAppsHelperResp {
        elf_interp,
        needed,
        verneed_count,
        cargo_invocations,
    };
    println!("{}", serde_json::to_string(&resp)?);
    Ok(())
}

/// Executes inside a private Linux mount namespace. Mounts verified `base` RO,
/// compiles real incompatible x86_64 ELF binaries (missing DT_NEEDED library,
/// unsupported GLIBC_2.999 VERNEED, and non-FHS PT_INTERP), and asserts the
/// production `verify_elf_abi_in_base` rejects every single one.
pub fn run_abi_negative_helper(req_path: &Path) -> Result<()> {
    let raw = fs::read(req_path).with_context(|| format!("reading {}", req_path.display()))?;
    let req: AbiNegativeHelperReq =
        serde_json::from_slice(&raw).context("parsing AbiNegativeHelperReq")?;

    let repo = open_verified_repo(&req.store_repo)?;
    let base_hex = strip_digest_prefix(&req.base_erofs_verity_digest, "fsverity-sha256:")?;

    let root = PathBuf::from(format!("/tmp/loam-abineg-root-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let usr_dst = root.join("usr");
    fs::create_dir_all(&usr_dst)?;
    mount_verified_digest(&repo, base_hex, &usr_dst)?;
    verify_overlay_verity_mount(&usr_dst)?;
    prepare_merged_usr_chroot(&root, &usr_dst)?;

    fs::create_dir_all(root.join("tmp"))?;
    mount(
        "tmpfs",
        root.join("tmp"),
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        None,
    )?;

    let detail = run_three_real_elf_abi_negatives(&root)?;
    let resp = AbiNegativeHelperResp {
        rejected: true,
        detail,
    };
    println!("{}", serde_json::to_string(&resp)?);
    Ok(())
}

fn run_three_real_elf_abi_negatives(root: &Path) -> Result<String> {
    let tmp = root.join("tmp");

    // Case A: real ELF with missing DT_NEEDED shared library.
    fs::write(tmp.join("stub.c"), "void loam_missing_sym(void) {}\n")?;
    fs::write(
        tmp.join("use_missing.c"),
        "extern void loam_missing_sym(void); int main(void) { loam_missing_sym(); return 0; }\n",
    )?;
    run_chroot_gcc(
        root,
        &[
            "-shared",
            "-fPIC",
            "-Wl,-soname,libloam_nonexistent_abi.so.99",
            "/tmp/stub.c",
            "-o",
            "/tmp/libloam_nonexistent_abi.so.99",
        ],
    )?;
    run_chroot_gcc(
        root,
        &[
            "/tmp/use_missing.c",
            "/tmp/libloam_nonexistent_abi.so.99",
            "-o",
            "/tmp/bad_missing_lib",
        ],
    )?;
    fs::remove_file(tmp.join("libloam_nonexistent_abi.so.99"))?;
    let err_missing = verify_elf_abi_in_base(root, "/tmp/bad_missing_lib")
        .err()
        .context("verify_elf_abi_in_base unexpectedly accepted missing DT_NEEDED library")?;
    let missing_msg = format!("{err_missing:#}");
    ensure!(
        missing_msg.contains("libloam_nonexistent_abi.so.99") && missing_msg.contains("not found"),
        "expected missing DT_NEEDED diagnostic for libloam_nonexistent_abi.so.99, got: {missing_msg}"
    );

    // Case B: real ELF requiring unsupported GCC_99.0 VERNEED against target libgcc_s.so.1.
    let verdef_msg = check_verneed_abi_negative(root, &tmp)?;

    // Case C: real ELF with non-FHS /nix/store PT_INTERP.
    fs::write(tmp.join("interp.c"), "int main(void) { return 0; }\n")?;
    run_chroot_gcc(
        root,
        &[
            "/tmp/interp.c",
            "-Wl,--dynamic-linker=/nix/store/00000000-glibc/lib/ld-linux-x86-64.so.2",
            "-o",
            "/tmp/bad_interp",
        ],
    )?;
    let err_interp = verify_elf_abi_in_base(root, "/tmp/bad_interp")
        .err()
        .context("verify_elf_abi_in_base unexpectedly accepted /nix/store PT_INTERP")?;
    let interp_msg = format!("{err_interp:#}");
    ensure!(
        interp_msg.contains("/nix/store"),
        "expected /nix/store PT_INTERP rejection, got: {interp_msg}"
    );

    Ok(format!(
        "rejected missing DT_NEEDED ({}), unsupported GCC_99.0 VERNEED ({}), and non-FHS PT_INTERP ({})",
        first_line(&missing_msg),
        first_line(&verdef_msg),
        first_line(&interp_msg),
    ))
}

fn check_verneed_abi_negative(root: &Path, tmp: &Path) -> Result<String> {
    fs::write(tmp.join("future_lib.c"), "void loam_future_sym(void) {}\n")?;
    fs::write(
        tmp.join("future.map"),
        "GCC_99.0 { global: loam_future_sym; local: *; };\n",
    )?;
    fs::write(
        tmp.join("use_future.c"),
        "extern void loam_future_sym(void); int main(void) { loam_future_sym(); return 0; }\n",
    )?;
    run_chroot_gcc(
        root,
        &[
            "-shared",
            "-fPIC",
            "-Wl,-soname,libgcc_s.so.1",
            "-Wl,--version-script=/tmp/future.map",
            "/tmp/future_lib.c",
            "-o",
            "/tmp/libgcc_s.so.1",
        ],
    )?;
    run_chroot_gcc(
        root,
        &[
            "/tmp/use_future.c",
            "-Wl,--no-as-needed",
            "/tmp/libgcc_s.so.1",
            "-o",
            "/tmp/bad_verneed",
        ],
    )?;
    fs::remove_file(tmp.join("libgcc_s.so.1"))?;
    let err_verneed = verify_elf_abi_in_base(root, "/tmp/bad_verneed")
        .err()
        .context("verify_elf_abi_in_base unexpectedly accepted GCC_99.0 VERNEED")?;
    let verneed_msg = format!("{err_verneed:#}");
    ensure!(
        verneed_msg.contains("GCC_99.0"),
        "expected GCC_99.0 rejection in verify_elf_abi_in_base, got: {verneed_msg}"
    );
    let readelf_v = Command::new("/usr/bin/chroot")
        .arg(root)
        .args(["/usr/bin/readelf", "-V", "/tmp/bad_verneed"])
        .output()
        .context("running readelf -V on /tmp/bad_verneed")?;
    ensure!(readelf_v.status.success(), "readelf -V failed");
    let err_verdef = verify_elf_verneed_in_base(root, &String::from_utf8_lossy(&readelf_v.stdout))
        .err()
        .context("verify_elf_verneed_in_base unexpectedly accepted GCC_99.0")?;
    let verdef_msg = format!("{err_verdef:#}");
    ensure!(
        verdef_msg.contains("lacks required ELF symbol version 'GCC_99.0'"),
        "expected explicit VERDEF mismatch for GCC_99.0, got: {verdef_msg}"
    );
    Ok(verdef_msg)
}

fn run_chroot_gcc(root: &Path, args: &[&str]) -> Result<()> {
    let out = Command::new("/usr/bin/chroot")
        .arg(root)
        .args(["/usr/bin/env", "-i", "PATH=/usr/bin", "TMPDIR=/tmp", "gcc"])
        .args(args)
        .output()
        .context("running chroot gcc for ABI negative test")?;
    ensure!(
        out.status.success(),
        "chroot gcc {:?} failed ({}): {}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

/// Executes inside a private Linux mount namespace. Mounts a real verity-enabled
/// `apps` EROFS image containing an escaping symlink and asserts production
/// `AppRef::resolve_confined` rejects it.
pub fn run_appref_escape_helper(req_path: &Path) -> Result<()> {
    let raw = fs::read(req_path).with_context(|| format!("reading {}", req_path.display()))?;
    let req: AppRefEscapeHelperReq =
        serde_json::from_slice(&raw).context("parsing AppRefEscapeHelperReq")?;

    let repo = open_verified_repo(&req.store_repo)?;
    let apps_hex = strip_digest_prefix(&req.apps_erofs_verity_digest, "fsverity-sha256:")?;
    let apps_dst = PathBuf::from(format!("/tmp/loam-escape-apps-{}", std::process::id()));
    let _ = fs::remove_dir_all(&apps_dst);
    fs::create_dir_all(&apps_dst)?;
    mount_verified_digest(&repo, apps_hex, &apps_dst)?;
    verify_overlay_verity_mount(&apps_dst)?;

    ensure!(
        Path::new("/usr/bin/id").is_file(),
        "expected /usr/bin/id escape target to exist in guest namespace"
    );
    let app_entry = AppEntry {
        rel_root: req.app_name.clone(),
        binary: format!("{}/{}", req.app_name, req.app_binary_rel),
    };
    let app_ref = AppRef {
        app: req.app_name,
        rel_path: req.app_binary_rel,
    };
    let err = app_ref
        .resolve_on_mounted_root(&apps_dst, &app_entry)
        .err()
        .context(
            "AppRef::resolve_on_mounted_root unexpectedly accepted symlink escaping apps mount",
        )?;
    let detail = format!("{err:#}");
    ensure!(
        detail.contains("escaped verified app root") && detail.contains("/usr/bin/id"),
        "expected explicit AppRef confinement rejection pointing to /usr/bin/id, got: {detail}"
    );

    let resp = AppRefEscapeHelperResp {
        rejected: true,
        detail,
    };
    println!("{}", serde_json::to_string(&resp)?);
    Ok(())
}

fn open_verified_repo(repo_path: &Path) -> Result<Repository<Sha256HashValue>> {
    let mut repo = Repository::<Sha256HashValue>::open_path(CWD, repo_path)
        .with_context(|| format!("opening composefs repository at {}", repo_path.display()))?;
    repo.require_verity()
        .context("composefs repository require_verity failed")?;
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))
        .context("setting IntegrityPolicy::Explicit(VerityState::Enabled)")?;
    Ok(repo)
}

fn mount_verified_digest(
    repo: &Repository<Sha256HashValue>,
    hex_digest: &str,
    target: &Path,
) -> Result<()> {
    let expected = Sha256HashValue::from_hex(hex_digest)
        .with_context(|| format!("parsing fsverity hex digest '{hex_digest}'"))?;
    let fd = repo
        .mount_digest(&expected, &MountOptions::default())
        .with_context(|| format!("mount_digest for {hex_digest}"))?;
    mount_at(fd, CWD, target).with_context(|| format!("mount_at {}", target.display()))?;
    Ok(())
}

fn verify_overlay_verity_mount(mountpoint: &Path) -> Result<()> {
    let target_str = mountpoint.to_string_lossy();
    let mounts = fs::read_to_string("/proc/mounts").context("reading /proc/mounts")?;
    let line = mounts
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some(target_str.as_ref()))
        .with_context(|| format!("mountpoint {} missing from /proc/mounts", target_str))?;
    let mut parts = line.split_whitespace();
    let fstype = parts.nth(2).unwrap_or("");
    let opts = parts.next().unwrap_or("");
    let opt_list: Vec<&str> = opts.split(',').collect();
    ensure!(
        fstype == "overlay",
        "expected overlay mount at {target_str}, got '{fstype}'"
    );
    ensure!(
        opt_list.contains(&"ro"),
        "expected read-only mount at {target_str}: {opts}"
    );
    ensure!(
        opt_list.contains(&"verity=require"),
        "expected verity=require mount at {target_str}: {opts}"
    );
    ensure!(
        !opt_list.iter().any(|o| o.starts_with("upperdir=")),
        "expected no writable upperdir at {target_str}: {opts}"
    );
    Ok(())
}

fn prepare_merged_usr_chroot(root: &Path, usr_dst: &Path) -> Result<()> {
    for (link, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
    ] {
        let dst = root.join(link);
        if fs::symlink_metadata(&dst).is_err() {
            symlink(target, &dst).with_context(|| format!("creating merged-usr symlink {link}"))?;
        }
    }
    let etc_dir = root.join("etc");
    fs::create_dir_all(&etc_dir)?;
    let vendor_etc = usr_dst.join("share/loam/vendor-etc");
    for file in ["ld.so.cache", "passwd", "group"] {
        fs::copy(vendor_etc.join(file), etc_dir.join(file))
            .with_context(|| format!("staging vendor etc/{file} into chroot"))?;
    }
    fs::create_dir_all(root.join("run"))?;
    fs::create_dir_all(root.join("dev"))?;
    let dev_null = root.join("dev/null");
    if !dev_null.exists() {
        fs::write(&dev_null, b"")?;
        mount("/dev/null", &dev_null, "", MountFlags::BIND, None)
            .context("bind-mounting /dev/null into Tier 2 chroot")?;
    }
    Ok(())
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or(s)
}
