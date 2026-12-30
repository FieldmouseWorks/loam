use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::mount::{MountOptions, mount_at};
use composefs::repository::{IntegrityPolicy, Repository, VerityState};
use loam_core::app_ref::AppRef;
use loam_core::seed::{
    AuthPolicy, SeedManifest, TrustExpectation, strip_digest_prefix, verify_seed,
};
use loam_core::systemd::{
    systemd_quote_exec_arg, validate_finite_stop_timeout, validate_runtime_socket,
    validate_service_message, validate_unit_name,
};
use rustix::fs::{CWD, Gid, Uid, chown};
use rustix::mount::{MountFlags, mount, mount_move};
use rustix::process::chroot;
use serde::{Deserialize, Serialize};

use crate::spike0::{classify_error, emit_report, verify_mount_line};
use crate::sys;

const STORE_DEV: &str = "/dev/vda";
const MANIFEST_DEV: &str = "/dev/vdb";
const BUILDER_ROOT_DEV: &str = "/dev/vda3";
const STORE_MNT: &str = "/mnt/store";
const MANIFEST_MNT: &str = "/mnt/manifest";
const BUILDER_MNT: &str = "/mnt/builder";
const SYSROOT: &str = "/sysroot";
const TRUST_PUBKEY_PATH: &str = "/etc/loam/trust/pubkey.ed25519";
const TRUST_EXPECT_PATH: &str = "/etc/loam/trust/expect.json";

#[derive(Debug, Serialize)]
pub struct Tier3InitReport {
    pub ok: bool,
    pub mode: &'static str,
    pub kernel_release: String,
    pub failed_phase: Option<String>,
    pub error_kind: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigHost {
    name: String,
    machine_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigAccounts {
    groups: BTreeMap<String, u32>,
    users: BTreeMap<String, ConfigUser>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigUser {
    uid: u32,
    gid: u32,
    home: String,
    #[serde(default)]
    shell: Option<String>,
    #[serde(default)]
    login: bool,
    #[serde(default)]
    system: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigAppService {
    unit_name: String,
    app_ref: AppRef,
    socket: String,
    message: String,
    stop_timeout: String,
    abort_timeout: String,
}

/// Runs inside the disposable Arch builder KVM guest: mounts `/dev/vda3`
/// (btrfs), stages `loam-agent` + 9p read-only shares + RAM `/tmp`, chroots
/// into the builder root, and invokes `loam-agent <mode>`.
pub fn run_builder_boot(cmdline: &BTreeMap<String, String>) -> Result<()> {
    let agent_mode = cmdline
        .get("loam.agent_mode")
        .context("missing loam.agent_mode on cmdline")?;

    sys::load_modules(sys::BUILDER_AND_TIER3_MODULES)?;
    sys::wait_for_device(Path::new(BUILDER_ROOT_DEV), Duration::from_secs(10))?;
    mount(
        BUILDER_ROOT_DEV,
        BUILDER_MNT,
        "btrfs",
        MountFlags::empty(),
        None,
    )
    .with_context(|| format!("mounting {BUILDER_ROOT_DEV} (btrfs) at {BUILDER_MNT}"))?;

    for rel in [
        "proc",
        "sys",
        "dev",
        "run",
        "tmp",
        "mnt/cargo-home",
        "mnt/in",
    ] {
        fs::create_dir_all(Path::new(BUILDER_MNT).join(rel))?;
    }
    mount(
        "tmpfs",
        "/mnt/builder/tmp",
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        Some(c"size=4G,mode=1777"),
    )
    .context("mounting 4G tmpfs on /mnt/builder/tmp")?;
    mount("/proc", "/mnt/builder/proc", "", MountFlags::BIND, None)?;
    mount("/sys", "/mnt/builder/sys", "", MountFlags::BIND, None)?;
    mount(
        "/dev",
        "/mnt/builder/dev",
        "",
        MountFlags::BIND | MountFlags::REC,
        None,
    )?;
    mount("/run", "/mnt/builder/run", "", MountFlags::BIND, None)?;
    sys::mount_9p_ro("loam_cargo", "/mnt/builder/mnt/cargo-home")?;
    sys::mount_9p_ro("loam_in", "/mnt/builder/mnt/in")?;

    let agent_dst = Path::new("/mnt/builder/run/loam-agent");
    fs::copy("/usr/bin/loam-agent", agent_dst).context("staging /run/loam-agent")?;
    fs::set_permissions(agent_dst, fs::Permissions::from_mode(0o755))?;

    chroot(BUILDER_MNT).context("chroot into /mnt/builder")?;
    std::env::set_current_dir("/").context("chdir / after builder chroot")?;

    let status = Command::new("/run/loam-agent")
        .arg(agent_mode)
        .env("LOAM_BUILDER_GUEST", "1")
        .env("PATH", "/usr/bin:/usr/sbin")
        .status()
        .context("spawning /run/loam-agent inside builder guest")?;
    rustix::fs::sync();
    if !status.success() {
        eprintln!("loam-init: loam-agent exited with {status}");
    }
    Ok(())
}

/// Runs Tier 3 cold-boot verification: verifies `seed.json` on `/dev/vdb`,
/// mounts all three verity-protected `composefs` products from read-only
/// `/dev/vda`, materializes `/sysroot/etc`, and `switch_root`s into Arch
/// `systemd`. On any verification/mount failure, emits a structured
/// `Tier3InitReport` and returns `Ok(())` so PID 1 powers off cleanly.
pub fn run_tier3_boot(cmdline: &BTreeMap<String, String>) -> Result<()> {
    sys::load_modules_from_order_file(Path::new("/usr/lib/modules/load-order.txt"))?;

    let expected_seed = match cmdline.get("loam.seed") {
        Some(v) => v.as_str(),
        None => {
            emit_failure("parse_cmdline", "missing_loam_seed", "missing loam.seed");
            return Ok(());
        }
    };

    let manifest = match verify_manifest_from_vdb(expected_seed) {
        Ok(m) => m,
        Err((phase, kind, msg)) => {
            emit_failure(phase, kind, &msg);
            return Ok(());
        }
    };

    let mounted = match mount_three_products(&manifest) {
        Ok(m) => m,
        Err((phase, kind, msg)) => {
            emit_failure(phase, kind, &msg);
            return Ok(());
        }
    };

    let enable_e1 = cmdline.get("loam.e1_probe").map(String::as_str) == Some("1");
    if let Err(err) = prepare_sysroot(&manifest, &mounted, enable_e1) {
        emit_failure("prepare_sysroot", "sysroot_error", &format!("{err:#}"));
        return Ok(());
    }

    switch_root_to_systemd()
}

struct MountedProducts {
    apps_hex: String,
    config_hex: String,
    apps_sysroot_path: PathBuf,
    config_sysroot_path: PathBuf,
}

fn verify_manifest_from_vdb(
    expected_seed: &str,
) -> std::result::Result<SeedManifest, (&'static str, &'static str, String)> {
    sys::wait_for_device(Path::new(MANIFEST_DEV), Duration::from_secs(10))
        .and_then(|()| sys::mount_erofs_ro(MANIFEST_DEV, MANIFEST_MNT))
        .map_err(|e| ("mount_manifest", "mount_error", format!("{e:#}")))?;

    let pubkey_bytes = fs::read(TRUST_PUBKEY_PATH)
        .map_err(|e| ("load_trust_anchor", "trust_anchor_error", format!("{e}")))?;
    let pubkey: [u8; 32] = pubkey_bytes.try_into().map_err(|_| {
        (
            "load_trust_anchor",
            "trust_anchor_error",
            "embedded pubkey must be 32 bytes".to_string(),
        )
    })?;
    let expect_bytes = fs::read(TRUST_EXPECT_PATH)
        .map_err(|e| ("load_trust_anchor", "trust_anchor_error", format!("{e}")))?;
    let expectation: TrustExpectation = serde_json::from_slice(&expect_bytes)
        .map_err(|e| ("load_trust_anchor", "trust_anchor_error", format!("{e}")))?;

    let seed_bytes = fs::read(Path::new(MANIFEST_MNT).join("seed.json"))
        .map_err(|e| ("read_seed", "missing_seed_json", format!("{e}")))?;

    let auth_policy_path = Path::new(MANIFEST_MNT).join("auth-policy.json");
    let auth_policy = match fs::read(&auth_policy_path) {
        Ok(raw) => {
            let parsed: AuthPolicy = serde_json::from_slice(&raw)
                .map_err(|e| ("read_auth_policy", "auth_policy_error", format!("{e}")))?;
            Some(parsed)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(("read_auth_policy", "auth_policy_error", format!("{e}"))),
    };

    verify_seed(
        &seed_bytes,
        expected_seed,
        &pubkey,
        &expectation,
        auth_policy.as_ref(),
    )
    .map_err(|e| ("verify_seed", e.kind(), e.to_string()))
}

fn mount_three_products(
    manifest: &SeedManifest,
) -> std::result::Result<MountedProducts, (&'static str, &'static str, String)> {
    sys::wait_for_device(Path::new(STORE_DEV), Duration::from_secs(10))
        .and_then(|()| sys::mount_ext4(STORE_DEV, STORE_MNT, true))
        .map_err(|e| ("mount_store_ro", "mount_error", format!("{e:#}")))?;

    let mut repo = Repository::<Sha256HashValue>::open_path(CWD, "/mnt/store/repo")
        .map_err(|e| ("open_repo", "open_repo_error", format!("{e:#}")))?;
    repo.require_verity()
        .map_err(|e| ("require_verity", "verity_required", format!("{e:#}")))?;
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))
        .map_err(|e| ("set_policy", "policy_error", format!("{e:#}")))?;

    init_sysroot_skeleton().map_err(|e| ("init_sysroot", "sysroot_error", format!("{e:#}")))?;

    let base_hex = strip_digest_prefix(
        &manifest.products.base.erofs_verity_digest,
        "fsverity-sha256:",
    )
    .map_err(|e| ("parse_base_digest", "bad_digest", format!("{e:#}")))?;
    let apps_hex = strip_digest_prefix(
        &manifest.products.apps.erofs_verity_digest,
        "fsverity-sha256:",
    )
    .map_err(|e| ("parse_apps_digest", "bad_digest", format!("{e:#}")))?
    .to_string();
    let config_hex = strip_digest_prefix(
        &manifest.products.config.erofs_verity_digest,
        "fsverity-sha256:",
    )
    .map_err(|e| ("parse_config_digest", "bad_digest", format!("{e:#}")))?
    .to_string();

    let usr_dst = PathBuf::from(SYSROOT).join("usr");
    let apps_dst = PathBuf::from(SYSROOT).join("opt/loam/apps").join(&apps_hex);
    let cfg_dst = PathBuf::from(SYSROOT)
        .join("opt/loam/configs")
        .join(&config_hex);

    mount_verified_product(&repo, base_hex, &usr_dst, "mount_base")?;
    mount_verified_product(&repo, &apps_hex, &apps_dst, "mount_apps")?;
    mount_verified_product(&repo, &config_hex, &cfg_dst, "mount_config")?;

    Ok(MountedProducts {
        apps_hex,
        config_hex,
        apps_sysroot_path: apps_dst,
        config_sysroot_path: cfg_dst,
    })
}

fn mount_verified_product(
    repo: &Repository<Sha256HashValue>,
    hex_digest: &str,
    target: &Path,
    phase: &'static str,
) -> std::result::Result<(), (&'static str, &'static str, String)> {
    fs::create_dir_all(target).map_err(|e| (phase, "mkdir_error", format!("{e}")))?;
    let digest = Sha256HashValue::from_hex(hex_digest)
        .map_err(|e| (phase, "bad_digest", format!("{e:#}")))?;
    let fd = repo
        .mount_digest(&digest, &MountOptions::default())
        .map_err(|e| {
            (
                phase,
                classify_error(&e).unwrap_or("mount_digest_error"),
                format!("{e:#}"),
            )
        })?;
    mount_at(fd, CWD, target).map_err(|e| (phase, "mount_at_error", format!("{e:#}")))?;
    let target_str = target.to_string_lossy();
    verify_mount_line(&target_str).map_err(|e| (phase, "mount_opts_error", format!("{e:#}")))?;
    Ok(())
}

fn init_sysroot_skeleton() -> Result<()> {
    mount(
        "tmpfs",
        SYSROOT,
        "tmpfs",
        MountFlags::empty(),
        Some(c"size=2G,mode=0755"),
    )
    .context("mounting writable tmpfs at /sysroot")?;

    for rel in [
        "usr",
        "etc",
        "etc/loam",
        "etc/systemd/system",
        "etc/systemd/system/multi-user.target.wants",
        "var",
        "var/lib",
        "var/log",
        "var/tmp",
        "tmp",
        "run",
        "proc",
        "sys",
        "dev",
        "root",
        "home",
        "opt",
        "opt/loam",
        "opt/loam/apps",
        "opt/loam/configs",
        "mnt",
    ] {
        fs::create_dir_all(Path::new(SYSROOT).join(rel))?;
    }
    fs::set_permissions(
        Path::new(SYSROOT).join("tmp"),
        fs::Permissions::from_mode(0o1777),
    )?;
    fs::set_permissions(
        Path::new(SYSROOT).join("var/tmp"),
        fs::Permissions::from_mode(0o1777),
    )?;
    fs::set_permissions(
        Path::new(SYSROOT).join("root"),
        fs::Permissions::from_mode(0o700),
    )?;

    for (link, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
        ("var/run", "../run"),
    ] {
        symlink(target, Path::new(SYSROOT).join(link))
            .with_context(|| format!("symlinking /sysroot/{link} -> {target}"))?;
    }
    Ok(())
}

fn prepare_sysroot(
    manifest: &SeedManifest,
    mounted: &MountedProducts,
    enable_e1: bool,
) -> Result<()> {
    let sysroot = Path::new(SYSROOT);
    let vendor_etc = sysroot.join("usr/share/loam/vendor-etc");
    let etc = sysroot.join("etc");

    project_base_etc(&vendor_etc, sysroot, &mounted.config_sysroot_path)?;
    stage_run_loam_current(mounted)?;
    let (app_svc, runtime_exec) = materialize_app_service(manifest, mounted, sysroot)?;

    let unit_dir = etc.join("systemd/system");
    for masked in [
        "systemd-sysusers.service",
        "systemd-firstboot.service",
        "serial-getty@ttyS0.service",
        "getty@tty1.service",
    ] {
        symlink("/dev/null", unit_dir.join(masked))?;
    }

    if enable_e1 {
        stage_tier3_e1_probe(mounted, &app_svc, &runtime_exec, &unit_dir)?;
    }

    Ok(())
}

fn project_base_etc(vendor_etc: &Path, sysroot: &Path, config_dir: &Path) -> Result<()> {
    let etc = sysroot.join("etc");
    copy_tree(
        &vendor_etc.join("ca-certificates/extracted"),
        &etc.join("ca-certificates/extracted"),
    )
    .context("projecting retained ca-certificates")?;
    copy_tree(&vendor_etc.join("ssl"), &etc.join("ssl")).context("projecting retained etc/ssl")?;
    fs::copy(vendor_etc.join("ld.so.cache"), etc.join("ld.so.cache"))
        .context("projecting retained ld.so.cache")?;

    let accounts: ConfigAccounts =
        serde_json::from_slice(&fs::read(config_dir.join("accounts.json"))?)
            .context("parsing config accounts.json")?;
    materialize_accounts(vendor_etc, sysroot, &accounts)?;

    let host_cfg: ConfigHost = serde_json::from_slice(&fs::read(config_dir.join("host.json"))?)
        .context("parsing config host.json")?;
    fs::write(etc.join("hostname"), format!("{}\n", host_cfg.name))?;
    let mid_path = etc.join("machine-id");
    fs::write(&mid_path, format!("{}\n", host_cfg.machine_id))?;
    fs::set_permissions(&mid_path, fs::Permissions::from_mode(0o444))?;
    symlink("../usr/lib/os-release", etc.join("os-release"))?;
    fs::write(
        etc.join("nsswitch.conf"),
        "passwd: files\ngroup: files\nshadow: files\ngshadow: files\nhosts: files\n",
    )?;
    fs::copy(config_dir.join("boot.json"), etc.join("loam/boot.json"))
        .context("projecting boot.json")?;
    let health_src = config_dir.join("health.d");
    if health_src.is_dir() {
        copy_tree(&health_src, &etc.join("loam/health.d")).context("projecting health.d probes")?;
    }
    let state_src = config_dir.join("state-contracts.json");
    if state_src.is_file() {
        fs::copy(&state_src, etc.join("loam/state-contracts.json"))
            .context("projecting state-contracts.json")?;
    }
    let runners_src = config_dir.join("runners.json");
    if runners_src.is_file() {
        fs::copy(&runners_src, etc.join("loam/runners.json")).context("projecting runners.json")?;
    }
    let deploy_src = config_dir.join("deploy.json");
    if deploy_src.is_file() {
        fs::copy(&deploy_src, etc.join("loam/deploy.json")).context("projecting deploy.json")?;
    }
    Ok(())
}

fn stage_run_loam_current(mounted: &MountedProducts) -> Result<()> {
    let run_loam = Path::new("/run/loam");
    let run_cur = run_loam.join("current");
    fs::create_dir_all(&run_cur)?;
    fs::copy(
        Path::new(MANIFEST_MNT).join("seed.json"),
        run_loam.join("booted-seed.json"),
    )?;
    symlink(
        format!("/opt/loam/apps/{}", mounted.apps_hex),
        run_cur.join("apps"),
    )?;
    symlink(
        format!("/opt/loam/configs/{}", mounted.config_hex),
        run_cur.join("config"),
    )?;
    symlink("/run/loam/booted-seed.json", run_cur.join("seed.json"))?;
    Ok(())
}

fn materialize_app_service(
    manifest: &SeedManifest,
    mounted: &MountedProducts,
    sysroot: &Path,
) -> Result<(ConfigAppService, String)> {
    let app_svc: ConfigAppService = serde_json::from_slice(&fs::read(
        mounted.config_sysroot_path.join("app-service.json"),
    )?)
    .context("parsing config app-service.json")?;
    validate_unit_name(&app_svc.unit_name)?;
    validate_runtime_socket(&app_svc.socket)?;
    let stop_secs = validate_finite_stop_timeout(&app_svc.stop_timeout)?;
    let abort_secs = validate_finite_stop_timeout(&app_svc.abort_timeout)?;
    validate_service_message(&app_svc.message)?;

    let entry = manifest
        .products
        .apps
        .entries
        .get(&app_svc.app_ref.app)
        .with_context(|| {
            format!(
                "app '{}' missing from seed apps.entries",
                app_svc.app_ref.app
            )
        })?;
    let resolved_in_sysroot = app_svc
        .app_ref
        .resolve_on_mounted_root(&mounted.apps_sysroot_path, entry)?;
    let rel_exec = resolved_in_sysroot
        .strip_prefix(sysroot)
        .context("resolved AppRef path not inside /sysroot")?;
    let runtime_exec = format!("/{}", rel_exec.display());

    let unit_dir = sysroot.join("etc/systemd/system");
    let wants_dir = unit_dir.join("multi-user.target.wants");
    let q_exec = systemd_quote_exec_arg(&runtime_exec)?;
    let q_sock = systemd_quote_exec_arg(&app_svc.socket)?;
    let q_msg = systemd_quote_exec_arg(&app_svc.message)?;
    let svc_unit = format!(
        "[Unit]\n\
         Description=Loam M1 Probe Service\n\
         After=local-fs.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         RuntimeDirectory=m1-probe\n\
         ExecStart={q_exec} --socket {q_sock} --message {q_msg}\n\
         TimeoutStopSec={stop_secs}s\n\
         TimeoutAbortSec={abort_secs}s\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    fs::write(unit_dir.join(&app_svc.unit_name), svc_unit)?;
    symlink(
        format!("../{}", app_svc.unit_name),
        wants_dir.join(&app_svc.unit_name),
    )?;
    Ok((app_svc, runtime_exec))
}

fn stage_tier3_e1_probe(
    mounted: &MountedProducts,
    app_svc: &ConfigAppService,
    runtime_exec: &str,
    unit_dir: &Path,
) -> Result<()> {
    sys::mount_9p_ro("loam_rustup", "/sysroot/mnt/rustup-mirror")?;
    let probe_dst = Path::new("/run/loam/tier3-probe.sh");
    fs::copy("/etc/loam/e1/tier3-probe.sh", probe_dst)
        .context("staging authenticated tier3-probe.sh from verifier initrd")?;
    fs::set_permissions(probe_dst, fs::Permissions::from_mode(0o755))?;
    // Deliver expected message, resolved executable path, and E1 toolchain via
    // files so arbitrary spaces/quotes/%/$ never touch systemd Environment=.
    fs::write("/run/loam/expected-message.txt", &app_svc.message)
        .context("writing /run/loam/expected-message.txt")?;
    fs::write("/run/loam/probe-exec.txt", runtime_exec)
        .context("writing /run/loam/probe-exec.txt")?;
    fs::copy(
        "/etc/loam/e1/e1-toolchain.txt",
        "/run/loam/e1-toolchain.txt",
    )
    .context("staging authenticated /run/loam/e1-toolchain.txt from verifier initrd")?;

    let probe_unit = format!(
        "[Unit]\n\
         Description=Loam M1 Tier 3 Cold-Boot & E1 Verification Probe\n\
         After=multi-user.target {}\n\
         Wants={}\n\
         SuccessAction=poweroff-immediate\n\
         FailureAction=poweroff-immediate\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         Environment=LOAM_PROBE_UNIT={}\n\
         Environment=LOAM_PROBE_SOCKET={}\n\
         Environment=LOAM_APPS_DIGEST={}\n\
         Environment=LOAM_CONFIG_DIGEST={}\n\
         ExecStart=/run/loam/tier3-probe.sh\n\
         StandardOutput=tty\n\
         StandardError=tty\n\
         TTYPath=/dev/ttyS0\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        app_svc.unit_name,
        app_svc.unit_name,
        app_svc.unit_name,
        app_svc.socket,
        mounted.apps_hex,
        mounted.config_hex
    );
    fs::write(unit_dir.join("loam-tier3-probe.service"), probe_unit)?;
    symlink(
        "../loam-tier3-probe.service",
        unit_dir.join("multi-user.target.wants/loam-tier3-probe.service"),
    )?;
    Ok(())
}

fn materialize_accounts(vendor_etc: &Path, sysroot: &Path, cfg: &ConfigAccounts) -> Result<()> {
    let mut passwd = fs::read_to_string(vendor_etc.join("passwd"))?;
    let mut group = fs::read_to_string(vendor_etc.join("group"))?;
    let mut shadow = fs::read_to_string(vendor_etc.join("shadow"))?;
    let mut gshadow = fs::read_to_string(vendor_etc.join("gshadow"))?;

    let mut seen_uids = collect_ids(&passwd)?;
    let mut seen_gids = collect_ids(&group)?;

    for (name, &gid) in &cfg.groups {
        ensure!(
            seen_gids.insert(gid),
            "duplicate GID {gid} for group '{name}'"
        );
        if !group.ends_with('\n') {
            group.push('\n');
        }
        group.push_str(&format!("{name}:x:{gid}:\n"));
        if !gshadow.ends_with('\n') {
            gshadow.push('\n');
        }
        gshadow.push_str(&format!("{name}:*::\n"));
    }

    for (name, user) in &cfg.users {
        ensure!(
            seen_uids.insert(user.uid),
            "duplicate UID {} for user '{name}'",
            user.uid
        );
        let shell = user
            .shell
            .as_deref()
            .unwrap_or(if user.system || !user.login {
                "/usr/bin/nologin"
            } else {
                "/usr/bin/bash"
            });
        if !passwd.ends_with('\n') {
            passwd.push('\n');
        }
        passwd.push_str(&format!(
            "{name}:x:{}:{}:{name}:{}:{shell}\n",
            user.uid, user.gid, user.home
        ));
        if !shadow.ends_with('\n') {
            shadow.push('\n');
        }
        shadow.push_str(&format!("{name}:!:::::::\n"));

        materialize_safe_home_dir(sysroot, name, &user.home, user.uid, user.gid)?;
    }

    let etc = sysroot.join("etc");
    fs::write(etc.join("passwd"), passwd)?;
    fs::write(etc.join("group"), group)?;
    fs::write(etc.join("shadow"), shadow)?;
    fs::write(etc.join("gshadow"), gshadow)?;
    fs::set_permissions(etc.join("shadow"), fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(etc.join("gshadow"), fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Validates and creates an account-owned home directory strictly as a single
/// child component directly beneath `/home/<name>` or `/var/lib/<name>`
/// (excluding protected system dirs), refusing symlinks along the path,
/// refusing to `chown` any pre-existing directory, and explicitly applying the
/// declared `0750` mode (R2-4, R3-3).
fn materialize_safe_home_dir(
    sysroot: &Path,
    user_name: &str,
    home: &str,
    uid: u32,
    gid: u32,
) -> Result<()> {
    let approved = if let Some(rest) = home.strip_prefix("/home/") {
        !rest.is_empty() && !rest.contains('/')
    } else if let Some(rest) = home.strip_prefix("/var/lib/") {
        !rest.is_empty() && !rest.contains('/') && !matches!(rest, "loam" | "systemd" | "pacman")
    } else {
        false
    };
    ensure!(
        approved
            && !home.ends_with('/')
            && !home
                .bytes()
                .any(|b| b == b':' || b.is_ascii_whitespace() || b.is_ascii_control()),
        "user '{user_name}' has unapproved or unsafe home directory '{home}'"
    );
    let segments: Vec<&str> = home[1..].split('/').collect();
    ensure!(
        ((segments.len() == 2 && segments[0] == "home")
            || (segments.len() == 3 && segments[0] == "var" && segments[1] == "lib"))
            && segments
                .iter()
                .all(|s| !s.is_empty() && *s != "." && *s != ".."),
        "user '{user_name}' home '{home}' must be a single child beneath /home or /var/lib"
    );

    let mut cur = sysroot.to_path_buf();
    for seg in &segments[..segments.len() - 1] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                "home parent '{}' is a symlink or non-directory",
                cur.display()
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .with_context(|| format!("creating home parent {}", cur.display()))?;
            }
            Err(e) => return Err(e).with_context(|| format!("lstat {}", cur.display())),
        }
    }
    cur.push(segments[segments.len() - 1]);
    ensure!(
        matches!(fs::symlink_metadata(&cur), Err(e) if e.kind() == ErrorKind::NotFound),
        "refusing to chown pre-existing path or symlink at '{}'",
        cur.display()
    );
    fs::create_dir(&cur).with_context(|| format!("creating home {}", cur.display()))?;
    fs::set_permissions(&cur, fs::Permissions::from_mode(0o750))
        .with_context(|| format!("chmod 0750 on {}", cur.display()))?;
    chown(&cur, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
        .with_context(|| format!("chowning {}", cur.display()))?;
    Ok(())
}

fn collect_ids(content: &str) -> Result<BTreeSet<u32>> {
    let mut ids = BTreeSet::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        ensure!(cols.len() >= 3, "malformed account line: '{trimmed}'");
        let id: u32 = cols[2].parse()?;
        ids.insert(id);
    }
    Ok(ids)
}

fn switch_root_to_systemd() -> Result<()> {
    sys::unmount_clean(MANIFEST_MNT)?;

    // Keep the underlying ext4-verity composefs store alive across switch_root.
    fs::create_dir_all("/run/loam/store")?;
    mount_move(STORE_MNT, "/run/loam/store").context("moving /mnt/store -> /run/loam/store")?;

    for dir in ["dev", "proc", "sys", "run"] {
        let src = format!("/{dir}");
        let dst = format!("{SYSROOT}/{dir}");
        mount_move(&src, &dst).with_context(|| format!("mount_move {src} -> {dst}"))?;
    }

    let root_dev = fs::metadata("/")?.dev();
    clean_initramfs_dir(Path::new("/"), root_dev);

    std::env::set_current_dir(SYSROOT).context("chdir /sysroot")?;
    mount_move(".", "/").context("mount_move /sysroot -> /")?;
    chroot(".").context("chroot .")?;
    std::env::set_current_dir("/").context("chdir / after switch_root")?;

    let init_bin = if Path::new("/sbin/init").exists() {
        "/sbin/init"
    } else if Path::new("/usr/lib/systemd/systemd").exists() {
        "/usr/lib/systemd/systemd"
    } else {
        bail!("neither /sbin/init nor /usr/lib/systemd/systemd exists in /sysroot");
    };

    let err = Command::new(init_bin).arg("--show-status=false").exec();
    Err(anyhow::Error::new(err).context(format!("exec {init_bin}")))
}

fn clean_initramfs_dir(dir: &Path, root_dev: u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == Path::new(SYSROOT) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.dev() != root_dev {
            continue;
        }
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            clean_initramfs_dir(&path, root_dev);
            let _ = fs::remove_dir(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    let meta =
        fs::symlink_metadata(src).with_context(|| format!("lstat source {}", src.display()))?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        symlink(&target, dst)?;
        return Ok(());
    }
    if meta.file_type().is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if meta.file_type().is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        fs::set_permissions(dst, meta.permissions())?;
    }
    Ok(())
}

fn emit_failure(phase: &str, kind: &str, msg: &str) {
    emit_report(&Tier3InitReport {
        ok: false,
        mode: "tier3-boot",
        kernel_release: sys::kernel_release(),
        failed_phase: Some(phase.to_string()),
        error_kind: Some(kind.to_string()),
        error: Some(msg.to_string()),
    });
}
