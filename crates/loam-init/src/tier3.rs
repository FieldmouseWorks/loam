use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::mount::{MountOptions, mount_at};
use composefs::repository::{IntegrityPolicy, Repository, VerityState};
use loam_core::boot_auth::compute_boot_id;
use loam_core::durable::statx_mnt_id_unique;
use loam_core::manifests::{BootMode, BootSelection};
use loam_core::seed::{
    AuthPolicy, SeedManifest, TrustExpectation, strip_digest_prefix, verify_seed,
};
use rustix::fs::CWD;
use rustix::mount::{MountFlags, mount, mount_move};
use rustix::process::chroot;
use serde::Serialize;

use crate::boot_mode::{
    PERSIST_MNT, ResolvedBootAuth, enforce_boot_state_contracts, verify_boot_from_persist,
};
use crate::spike0::{classify_error, emit_report, verify_mount_line};
use crate::sys;
use crate::tier3_sysroot::{init_sysroot_skeleton, prepare_sysroot};

const STORE_DEV: &str = "/dev/vda";
const MANIFEST_DEV: &str = "/dev/vdb";
const BUILDER_ROOT_DEV: &str = "/dev/vda3";
const STORE_MNT: &str = "/mnt/store";
pub(crate) const MANIFEST_MNT: &str = "/mnt/manifest";
const BUILDER_MNT: &str = "/mnt/builder";
pub(crate) const SYSROOT: &str = "/sysroot";
const TRUST_PUBKEY_PATH: &str = "/etc/loam/trust/pubkey.ed25519";
const TRUST_EXPECT_PATH: &str = "/etc/loam/trust/expect.json";
const M2_FAULT_CAPABILITY_PATH: &str = "/etc/loam/m2/fault-suite-enabled";

fn has_m2_probe_cmdline_arg(cmdline: &BTreeMap<String, String>) -> bool {
    cmdline.contains_key("loam.m2_probe")
        || cmdline.contains_key("loam.m2_boot_probe")
        || cmdline.contains_key("loam.m2_switch_smoke")
        || cmdline.contains_key("loam.m2_fault_partial_gen")
}

fn has_m2_fault_suite_capability(cap_path: &Path) -> bool {
    fs::symlink_metadata(cap_path).is_ok_and(|m| m.file_type().is_file())
}

#[derive(Debug, Serialize)]
pub struct Tier3InitReport {
    pub ok: bool,
    pub mode: &'static str,
    pub kernel_release: String,
    pub detected_insecure: Option<bool>,
    pub failed_phase: Option<String>,
    pub error_kind: Option<String>,
    pub errno: Option<i32>,
    pub error: Option<String>,
}

pub(crate) struct InitFailure {
    pub phase: &'static str,
    pub kind: &'static str,
    pub errno: Option<i32>,
    pub detected_insecure: Option<bool>,
    pub msg: String,
}

impl InitFailure {
    pub(crate) fn simple(
        phase: &'static str,
        kind: &'static str,
        detected_insecure: Option<bool>,
        msg: String,
    ) -> Self {
        Self {
            phase,
            kind,
            errno: None,
            detected_insecure,
            msg,
        }
    }

    pub(crate) fn from_anyhow(
        phase: &'static str,
        default_kind: &'static str,
        detected_insecure: Option<bool>,
        err: anyhow::Error,
    ) -> Self {
        let kind = classify_error(&err).unwrap_or(default_kind);
        let errno = err
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .and_then(std::io::Error::raw_os_error);
        Self {
            phase,
            kind,
            errno,
            detected_insecure,
            msg: format!("{err:#}"),
        }
    }
}

pub(crate) struct MountedProducts {
    pub detected_insecure: bool,
    pub base_hex: String,
    pub apps_hex: String,
    pub config_hex: String,
    pub base_mnt_id_unique: u64,
    pub apps_mnt_id_unique: u64,
    pub config_mnt_id_unique: u64,
    pub apps_sysroot_path: PathBuf,
    pub config_sysroot_path: PathBuf,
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
    if cmdline.get("loam.has_out_9p").map(String::as_str) == Some("1") {
        sys::mount_9p_rw("loam_out", "/mnt/builder/mnt/out")?;
    }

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

/// Runs Tier 3 / production cold-boot verification:
/// - In `loam.seed=<seed_sha256>` direct-launch mode (M1): verifies `seed.json`
///   on read-only `/dev/vdb`.
/// - In `loam.boot=<boot_id>` production mode (M2+): resolves `authorized.json`
///   on `/dev/vdb` (`/persist`), durably consumes single-use `pending_trial`
///   when applicable, verifies Ed25519 signature + `compute_boot_id == loam.boot`,
///   and enforces unconditional boot-time `I7` before `switch_root`.
///
/// On any verification/mount/read failure, flushes & unmounts `/mnt/persist`,
/// emits a structured `Tier3InitReport`, and returns `Ok(())` so PID 1 powers
/// off cleanly.
pub fn run_tier3_boot(cmdline: &BTreeMap<String, String>) -> Result<()> {
    // S1: Production initrds MUST NEVER honor M2 fault-suite or test-probe
    // kernel parameters (which create trusted_initrd_probe, enable fault
    // injection, or allow basic.target exceptions). Require the suite-only
    // capability embedded strictly in test initrds BEFORE mounting /persist.
    if has_m2_probe_cmdline_arg(cmdline)
        && !has_m2_fault_suite_capability(Path::new(M2_FAULT_CAPABILITY_PATH))
    {
        emit_failure(
            "tier3-boot",
            InitFailure::simple(
                "parse_cmdline",
                "probe_not_authorized_in_initrd",
                None,
                "M2 probe/fault kernel parameter rejected: initrd lacks /etc/loam/m2/fault-suite-enabled capability".into(),
            ),
        );
        return Ok(());
    }

    sys::load_modules_from_order_file(Path::new("/usr/lib/modules/load-order.txt"))?;

    let loam_boot = cmdline.get("loam.boot").map(String::as_str);
    let loam_seed = cmdline.get("loam.seed").map(String::as_str);
    let auth = match (loam_boot, loam_seed) {
        (Some(_), Some(_)) => {
            emit_failure(
                "tier3-boot",
                InitFailure::simple(
                    "parse_cmdline",
                    "conflicting_boot_selector",
                    None,
                    "both loam.boot and loam.seed specified on kernel cmdline".into(),
                ),
            );
            return Ok(());
        }
        (None, None) => {
            emit_failure(
                "tier3-boot",
                InitFailure::simple(
                    "parse_cmdline",
                    "missing_loam_seed",
                    None,
                    "missing loam.boot or loam.seed on kernel cmdline".into(),
                ),
            );
            return Ok(());
        }
        (Some(boot_id), None) => {
            let fallback = cmdline.get("loam.fallback").map(String::as_str);
            match verify_boot_from_persist(boot_id, fallback) {
                Ok(a) => a,
                Err(fail) => {
                    let _ = sys::unmount_clean(PERSIST_MNT);
                    emit_failure("tier3-boot", fail);
                    return Ok(());
                }
            }
        }
        (None, Some(expected_seed)) => match verify_manifest_from_vdb(expected_seed) {
            Ok(a) => a,
            Err(fail) => {
                emit_failure("tier3-boot", fail);
                return Ok(());
            }
        },
    };

    let (mounted, repo) = match mount_three_products(&auth.manifest, false) {
        Ok(m) => m,
        Err(fail) => {
            cleanup_failed_boot(auth.persist_mounted);
            emit_failure("tier3-boot", fail);
            return Ok(());
        }
    };

    if let Err(fail) = enforce_boot_state_contracts(&auth, &mounted, &repo) {
        cleanup_failed_boot(auth.persist_mounted);
        emit_failure("tier3-boot", fail);
        return Ok(());
    }
    drop(repo);

    let probe_mode = match resolve_initrd_probe_mode(cmdline, mounted.detected_insecure) {
        Ok(m) => m,
        Err(fail) => {
            cleanup_failed_boot(auth.persist_mounted);
            emit_failure("tier3-boot", fail);
            return Ok(());
        }
    };
    if let Err(fail) = prepare_sysroot(&auth, &mounted, probe_mode) {
        cleanup_failed_boot(auth.persist_mounted);
        emit_failure("tier3-boot", fail);
        return Ok(());
    }

    finish_switch_root(auth.persist_mounted, false, None)
}

fn resolve_initrd_probe_mode(
    cmdline: &BTreeMap<String, String>,
    detected_insecure: bool,
) -> std::result::Result<crate::tier3_sysroot::InitrdProbeMode, InitFailure> {
    if cmdline.get("loam.e1_probe").map(String::as_str) == Some("1") {
        Ok(crate::tier3_sysroot::InitrdProbeMode::Tier3E1)
    } else if cmdline.get("loam.m2_switch_smoke").map(String::as_str) == Some("1") {
        Ok(crate::tier3_sysroot::InitrdProbeMode::M2SwitchSmoke)
    } else if cmdline.get("loam.m2_boot_probe").map(String::as_str) == Some("1") {
        Ok(crate::tier3_sysroot::InitrdProbeMode::M2Boot)
    } else if let Some(name) = cmdline.get("loam.m2_probe") {
        let scenario = crate::m2_probes_a::M2ProbeScenario::from_cmdline(name).map_err(|err| {
            InitFailure::simple(
                "parse_cmdline",
                "invalid_m2_probe",
                Some(detected_insecure),
                format!("{err:#}"),
            )
        })?;
        Ok(crate::tier3_sysroot::InitrdProbeMode::M2FaultSuite {
            scenario,
            fault_partial_gen: cmdline.get("loam.m2_fault_partial_gen").map(String::as_str)
                == Some("1"),
        })
    } else {
        Ok(crate::tier3_sysroot::InitrdProbeMode::None)
    }
}

fn cleanup_failed_boot(persist_mounted: bool) {
    rustix::fs::sync();
    if persist_mounted {
        let _ = sys::unmount_clean(PERSIST_MNT);
    }
}

/// Read-only negative verification probe for `E7` Case 9b across `base`,
/// `apps`, and `config`: verifies signed `seed.json` on `/dev/vdb`, asserts
/// that plain `meta.json` actually causes `repo.require_verity()` to fail,
/// then applies `IntegrityPolicy::Explicit(VerityState::Enabled)` and proves
/// that a downgraded plain product EROFS image is still rejected with
/// `VerityMissing`. Strictly NEVER calls `switch_root`.
pub fn run_tier3_verify_explicit_only(cmdline: &BTreeMap<String, String>) -> Result<()> {
    const MODE: &str = "tier3-verify-explicit-only";
    sys::load_modules_from_order_file(Path::new("/usr/lib/modules/load-order.txt"))?;

    let expected_seed = match cmdline.get("loam.seed") {
        Some(v) => v.as_str(),
        None => {
            emit_failure(
                MODE,
                InitFailure::simple(
                    "parse_cmdline",
                    "missing_loam_seed",
                    None,
                    "missing loam.seed".into(),
                ),
            );
            return Ok(());
        }
    };

    let auth = match verify_manifest_from_vdb(expected_seed) {
        Ok(a) => a,
        Err(fail) => {
            emit_failure(MODE, fail);
            return Ok(());
        }
    };

    let res = mount_three_products(&auth.manifest, true).map(|(m, _)| m);
    if let Ok(apps_hex) = strip_digest_prefix(
        &auth.manifest.products.apps.erofs_verity_digest,
        "fsverity-sha256:",
    ) {
        let _ = sys::unmount_clean(&format!("{SYSROOT}/opt/loam/apps/{apps_hex}"));
    }
    if let Ok(cfg_hex) = strip_digest_prefix(
        &auth.manifest.products.config.erofs_verity_digest,
        "fsverity-sha256:",
    ) {
        let _ = sys::unmount_clean(&format!("{SYSROOT}/opt/loam/configs/{cfg_hex}"));
    }
    let _ = sys::unmount_clean(&format!("{SYSROOT}/usr"));
    let _ = sys::unmount_clean(MANIFEST_MNT);
    let _ = sys::unmount_clean(STORE_MNT);

    match res {
        Err(fail) => emit_failure(MODE, fail),
        Ok(mounted) => emit_failure(
            MODE,
            InitFailure::simple(
                "unexpected_pass",
                "explicit_only_mounted_all",
                Some(mounted.detected_insecure),
                "expected Explicit(VerityState::Enabled) to reject downgraded plain image".into(),
            ),
        ),
    }
    Ok(())
}

pub(crate) fn load_embedded_trust_anchor()
-> std::result::Result<([u8; 32], TrustExpectation), InitFailure> {
    let pubkey_bytes = fs::read(TRUST_PUBKEY_PATH).map_err(|e| {
        InitFailure::simple(
            "load_trust_anchor",
            "trust_anchor_error",
            None,
            format!("{e}"),
        )
    })?;
    let pubkey: [u8; 32] = pubkey_bytes.try_into().map_err(|_| {
        InitFailure::simple(
            "load_trust_anchor",
            "trust_anchor_error",
            None,
            "embedded pubkey must be 32 bytes".to_string(),
        )
    })?;
    let expect_bytes = fs::read(TRUST_EXPECT_PATH).map_err(|e| {
        InitFailure::simple(
            "load_trust_anchor",
            "trust_anchor_error",
            None,
            format!("{e}"),
        )
    })?;
    let expectation: TrustExpectation = serde_json::from_slice(&expect_bytes).map_err(|e| {
        InitFailure::simple(
            "load_trust_anchor",
            "trust_anchor_error",
            None,
            format!("{e}"),
        )
    })?;
    Ok((pubkey, expectation))
}

fn verify_manifest_from_vdb(
    expected_seed: &str,
) -> std::result::Result<ResolvedBootAuth, InitFailure> {
    sys::wait_for_device(Path::new(MANIFEST_DEV), Duration::from_secs(10))
        .and_then(|()| sys::mount_erofs_ro(MANIFEST_DEV, MANIFEST_MNT))
        .map_err(|e| {
            InitFailure::simple("mount_manifest", "mount_error", None, format!("{e:#}"))
        })?;

    let (pubkey, expectation) = load_embedded_trust_anchor()?;

    let seed_bytes = fs::read(Path::new(MANIFEST_MNT).join("seed.json"))
        .map_err(|e| InitFailure::simple("read_seed", "missing_seed_json", None, format!("{e}")))?;

    let auth_policy_path = Path::new(MANIFEST_MNT).join("auth-policy.json");
    let auth_policy = match fs::read(&auth_policy_path) {
        Ok(raw) => {
            let parsed: AuthPolicy = serde_json::from_slice(&raw).map_err(|e| {
                InitFailure::simple(
                    "read_auth_policy",
                    "auth_policy_error",
                    None,
                    format!("{e}"),
                )
            })?;
            Some(parsed)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => {
            return Err(InitFailure::simple(
                "read_auth_policy",
                "auth_policy_error",
                None,
                format!("{e}"),
            ));
        }
    };

    let manifest = verify_seed(
        &seed_bytes,
        expected_seed,
        &pubkey,
        &expectation,
        auth_policy.as_ref(),
    )
    .map_err(|e| InitFailure::simple("verify_seed", e.kind(), None, e.to_string()))?;

    let boot_id = compute_boot_id(&manifest).map_err(|e| {
        InitFailure::simple("compute_boot_id", "boot_id_error", None, format!("{e:#}"))
    })?;

    Ok(ResolvedBootAuth {
        mode: BootMode::Seed,
        selection: BootSelection::DirectSeed,
        boot_id,
        seed_sha256: expected_seed.to_string(),
        seed_bytes,
        manifest,
        pubkey,
        expectation,
        consumed_trial_id: None,
        retained_slots: Vec::new(),
        min_policy_epoch: auth_policy.map_or(1, |p| p.min_policy_epoch),
        persist_mounted: false,
        m3_extras: None,
    })
}

fn open_and_enforce_repo_policy(
    explicit_only_probe: bool,
) -> std::result::Result<(Repository<Sha256HashValue>, bool), InitFailure> {
    sys::wait_for_device(Path::new(STORE_DEV), Duration::from_secs(10))
        .and_then(|()| sys::mount_ext4(STORE_DEV, STORE_MNT, true))
        .map_err(|e| {
            InitFailure::simple("mount_store_ro", "mount_error", None, format!("{e:#}"))
        })?;

    let mut repo = Repository::<Sha256HashValue>::open_path(CWD, "/mnt/store/repo")
        .map_err(|e| InitFailure::simple("open_repo", "open_repo_error", None, format!("{e:#}")))?;
    let detected_insecure = repo.is_insecure();
    if explicit_only_probe {
        if repo.require_verity().is_ok() || !detected_insecure {
            return Err(InitFailure::simple(
                "assert_meta_downgraded",
                "meta_not_downgraded",
                Some(detected_insecure),
                "expected plain meta.json to fail require_verity() and report is_insecure=true"
                    .into(),
            ));
        }
    } else {
        repo.require_verity().map_err(|e| {
            InitFailure::simple(
                "require_verity",
                "verity_required",
                Some(detected_insecure),
                format!("{e:#}"),
            )
        })?;
    }
    repo.set_integrity_policy(IntegrityPolicy::Explicit(VerityState::Enabled))
        .map_err(|e| {
            InitFailure::simple(
                "set_policy",
                "policy_error",
                Some(detected_insecure),
                format!("{e:#}"),
            )
        })?;
    Ok((repo, detected_insecure))
}

fn mount_three_products(
    manifest: &SeedManifest,
    explicit_only_probe: bool,
) -> std::result::Result<(MountedProducts, Repository<Sha256HashValue>), InitFailure> {
    let (repo, detected_insecure) = open_and_enforce_repo_policy(explicit_only_probe)?;

    init_sysroot_skeleton().map_err(|e| {
        InitFailure::simple(
            "init_sysroot",
            "sysroot_error",
            Some(detected_insecure),
            format!("{e:#}"),
        )
    })?;

    mount_three_products_from_repo(manifest, repo, detected_insecure)
}

pub(crate) fn mount_three_products_from_repo(
    manifest: &SeedManifest,
    repo: Repository<Sha256HashValue>,
    detected_insecure: bool,
) -> std::result::Result<(MountedProducts, Repository<Sha256HashValue>), InitFailure> {
    let base_hex = strip_digest_prefix(
        &manifest.products.base.erofs_verity_digest,
        "fsverity-sha256:",
    )
    .map_err(|e| {
        InitFailure::simple(
            "parse_base_digest",
            "bad_digest",
            Some(detected_insecure),
            format!("{e:#}"),
        )
    })?
    .to_string();
    let apps_hex = strip_digest_prefix(
        &manifest.products.apps.erofs_verity_digest,
        "fsverity-sha256:",
    )
    .map_err(|e| {
        InitFailure::simple(
            "parse_apps_digest",
            "bad_digest",
            Some(detected_insecure),
            format!("{e:#}"),
        )
    })?
    .to_string();
    let config_hex = strip_digest_prefix(
        &manifest.products.config.erofs_verity_digest,
        "fsverity-sha256:",
    )
    .map_err(|e| {
        InitFailure::simple(
            "parse_config_digest",
            "bad_digest",
            Some(detected_insecure),
            format!("{e:#}"),
        )
    })?
    .to_string();

    let usr_dst = PathBuf::from(SYSROOT).join("usr");
    let apps_dst = PathBuf::from(SYSROOT).join("opt/loam/apps").join(&apps_hex);
    let cfg_dst = PathBuf::from(SYSROOT)
        .join("opt/loam/configs")
        .join(&config_hex);

    let base_mnt_id_unique =
        mount_verified_product(&repo, &base_hex, &usr_dst, "mount_base", detected_insecure)?;
    let apps_mnt_id_unique =
        mount_verified_product(&repo, &apps_hex, &apps_dst, "mount_apps", detected_insecure)?;
    let config_mnt_id_unique = mount_verified_product(
        &repo,
        &config_hex,
        &cfg_dst,
        "mount_config",
        detected_insecure,
    )?;

    Ok((
        MountedProducts {
            detected_insecure,
            base_hex,
            apps_hex,
            config_hex,
            base_mnt_id_unique,
            apps_mnt_id_unique,
            config_mnt_id_unique,
            apps_sysroot_path: apps_dst,
            config_sysroot_path: cfg_dst,
        },
        repo,
    ))
}

fn mount_verified_product(
    repo: &Repository<Sha256HashValue>,
    hex_digest: &str,
    target: &Path,
    phase: &'static str,
    detected_insecure: bool,
) -> std::result::Result<u64, InitFailure> {
    fs::create_dir_all(target).map_err(|e| {
        InitFailure::simple(
            phase,
            "mkdir_error",
            Some(detected_insecure),
            format!("{e}"),
        )
    })?;
    let digest = Sha256HashValue::from_hex(hex_digest).map_err(|e| {
        InitFailure::simple(
            phase,
            "bad_digest",
            Some(detected_insecure),
            format!("{e:#}"),
        )
    })?;
    let fd = repo
        .mount_digest(&digest, &MountOptions::default())
        .map_err(|e| {
            InitFailure::from_anyhow(phase, "mount_digest_error", Some(detected_insecure), e)
        })?;
    mount_at(fd, CWD, target).map_err(|e| {
        InitFailure::simple(
            phase,
            "mount_at_error",
            Some(detected_insecure),
            format!("{e:#}"),
        )
    })?;
    let target_str = target.to_string_lossy();
    verify_mount_line(&target_str).map_err(|e| {
        InitFailure::simple(
            phase,
            "mount_opts_error",
            Some(detected_insecure),
            format!("{e:#}"),
        )
    })?;
    let mnt_id_unique = statx_mnt_id_unique(target, true).map_err(|e| {
        InitFailure::simple(
            phase,
            "mount_id_error",
            Some(detected_insecure),
            format!("{e:#}"),
        )
    })?;
    Ok(mnt_id_unique)
}

pub(crate) fn finish_switch_root(
    persist_mounted: bool,
    store_already_in_run: bool,
    watchdog: Option<crate::watchdog::ArmedWatchdog>,
) -> Result<()> {
    if persist_mounted {
        mount_move(PERSIST_MNT, format!("{SYSROOT}/persist"))
            .context("moving /mnt/persist -> /sysroot/persist")?;
    } else {
        sys::unmount_clean(MANIFEST_MNT)?;
    }

    // Keep the underlying ext4-verity composefs store alive across switch_root
    // BEFORE moving /run -> /sysroot/run (S20). In M3 ZFS boot, both
    // /run/loam/store-rw and /run/loam/store already live under /run.
    if !store_already_in_run {
        fs::create_dir_all("/run/loam/store")?;
        mount_move(STORE_MNT, "/run/loam/store").context("moving /mnt/store -> /run/loam/store")?;
    }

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

    // Final non-magic keepalive ping & clean close right before execve so
    // `nowayout=1` stays armed while PID 1 opens the watchdog cleanly.
    if let Some(wdt) = watchdog {
        wdt.handoff_to_pid1()?;
    }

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

fn emit_failure(mode: &'static str, fail: InitFailure) {
    emit_report(&Tier3InitReport {
        ok: false,
        mode,
        kernel_release: sys::kernel_release(),
        detected_insecure: fail.detected_insecure,
        failed_phase: Some(fail.phase.to_string()),
        error_kind: Some(fail.kind.to_string()),
        errno: fail.errno,
        error: Some(fail.msg),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m2_probe_cmdline_gate_requires_suite_capability_file() {
        let mut cmd = BTreeMap::new();
        assert!(!has_m2_probe_cmdline_arg(&cmd));
        cmd.insert("loam.boot".into(), "sha256:abc".into());
        assert!(!has_m2_probe_cmdline_arg(&cmd));

        for key in [
            "loam.m2_probe",
            "loam.m2_boot_probe",
            "loam.m2_switch_smoke",
            "loam.m2_fault_partial_gen",
        ] {
            let mut c = cmd.clone();
            c.insert(key.into(), "1".into());
            assert!(
                has_m2_probe_cmdline_arg(&c),
                "expected {key} to trigger gate"
            );
        }
        assert!(!has_m2_fault_suite_capability(Path::new(
            "/nonexistent/loam/fault-suite-enabled"
        )));
    }
}
