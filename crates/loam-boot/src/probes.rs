//! Authenticated runtime mount-provenance and probe verification driven by the
//! verified `/run/loam/current` generation (`M3_SPEC.md` §2, §6.4, `S8`):
//! - Verifies all three live product mounts (`base` at `/usr`, `apps` at
//!   `/opt/loam/apps/<hex>`, `config` at `/opt/loam/configs/<hex>`) against the
//!   signed generation `seed.json`, `/proc/self/mountinfo`, `/run/loam/mounts.json`,
//!   and live `STATX_MNT_ID_UNIQUE` via shared `loam_core::mount_provenance`.
//! - `BootBlocker` unit check (`loam-boot trial`),
//! - Critical health unit & Unix-socket checks (`loam-boot settle`),
//! - Offline non-loopback network reachability probe (`loam-boot settle`).

use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_auth::{compute_boot_id, validate_raw_sha256};
use loam_core::boot_trial::{BootInventory, HealthProbeInventory, NetworkProbeSpec, RUN_LOAM_ROOT};
use loam_core::disk::{BootIdentity, host_id_to_le_bytes};
use loam_core::durable::read_confined_root_owned_file_under;
use loam_core::manifests::{
    ActiveWatchdogContext, BOOT_VERIFY_SCHEMA, BootVerifyResult, resolve_watchdog_sysfs_dir,
};
use loam_core::mount_provenance::{
    expected_product_mount_path, load_verified_mount_registry, verify_registered_mount_provenance,
};
use loam_core::seed::{AuthPolicy, SeedManifest, TrustExpectation, sha256_hex, verify_seed};
use loam_core::systemd::parse_systemd_timespan_usec;
use rustix::fs::{FileType, Mode, OFlags, fstat, major, minor, openat};

use crate::settle::TrustAnchor;

const BOOT_VERIFY_RESULT_FILE: &str = "boot-verify-result.json";

pub(crate) fn verify_boot_verify_passed(anchor: &TrustAnchor) -> Result<()> {
    let raw = read_confined_root_owned_file_under(
        Path::new(RUN_LOAM_ROOT),
        Path::new(BOOT_VERIFY_RESULT_FILE),
    )
    .context("reading /run/loam/boot-verify-result.json")?;
    let res: BootVerifyResult =
        serde_json::from_slice(&raw).context("parsing boot-verify-result.json")?;
    ensure!(
        res.schema == BOOT_VERIFY_SCHEMA
            && res.ok
            && res.kernel_boot_id == anchor.live_kboot
            && res.boot_id == anchor.boot_ctx.boot_id
            && res.booted_seed_sha256 == anchor.boot_ctx.booted_seed_sha256,
        "boot-verify-result.json did not pass for active boot (ok={}, err={:?})",
        res.ok,
        res.error
    );
    Ok(())
}

/// Verifies the identity-pinned hardware watchdog is active, `nowayout=1`,
/// held open by PID 1 at exact `(major, minor)`, and matches systemd's
/// `RuntimeWatchdogUSec` (`M3_SPEC.md` §5.1, §6.4).
pub fn verify_active_hardware_watchdog(w: &ActiveWatchdogContext) -> Result<()> {
    let sys_root = Path::new("/sys/class/watchdog");
    let resolved = resolve_watchdog_sysfs_dir(sys_root, &w.identity)
        .context("re-resolving identity-pinned hardware watchdog in sysfs")?;
    ensure!(
        resolved.dev_path == w.dev_path && resolved.major == w.major && resolved.minor == w.minor,
        "resolved watchdog {:?} ({}:{}) != boot-context {:?} ({}:{})",
        resolved.dev_path,
        resolved.major,
        resolved.minor,
        w.dev_path,
        w.major,
        w.minor
    );

    let dev_sys_dir = sys_root.join(&resolved.sysfs_name);
    let state = fs::read_to_string(dev_sys_dir.join("state"))
        .with_context(|| format!("reading {}/state", dev_sys_dir.display()))?;
    ensure!(
        state.trim() == "active",
        "watchdog {} state is '{}', expected 'active'",
        resolved.dev_path,
        state.trim()
    );
    let nowayout = fs::read_to_string(dev_sys_dir.join("nowayout"))
        .with_context(|| format!("reading {}/nowayout", dev_sys_dir.display()))?;
    ensure!(
        nowayout.trim() == "1",
        "watchdog {} nowayout is '{}', expected '1'",
        resolved.dev_path,
        nowayout.trim()
    );

    ensure!(
        pid1_holds_char_device(w.major, w.minor)?,
        "PID 1 does not hold an open character-device fd for {} ({}:{})",
        w.dev_path,
        w.major,
        w.minor
    );

    let out = Command::new("/usr/bin/systemctl")
        .args(["show", "--property=RuntimeWatchdogUSec", "--value"])
        .output()
        .context("querying systemd RuntimeWatchdogUSec")?;
    ensure!(
        out.status.success(),
        "systemctl show RuntimeWatchdogUSec failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let actual_usec = if let Ok(raw) = val_str.parse::<u64>() {
        raw
    } else {
        parse_systemd_timespan_usec(&val_str)
            .with_context(|| format!("parsing RuntimeWatchdogUSec '{val_str}'"))?
    };
    let expected_usec = u64::from(w.runtime_timeout_secs) * 1_000_000;
    ensure!(
        actual_usec == expected_usec,
        "systemd RuntimeWatchdogUSec {actual_usec} != expected {expected_usec} ('{val_str}')"
    );
    Ok(())
}

fn pid1_holds_char_device(expected_major: u32, expected_minor: u32) -> Result<bool> {
    let fd_dir = Path::new("/proc/1/fd");
    let entries = fs::read_dir(fd_dir).context("reading /proc/1/fd")?;
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(fd) = openat(
            rustix::fs::CWD,
            &p,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let Ok(st) = fstat(fd.as_fd()) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) == FileType::CharacterDevice
            && major(st.st_rdev) == expected_major
            && minor(st.st_rdev) == expected_minor
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn verify_hostid_matches(boot_identity: &BootIdentity) -> Result<()> {
    let expected = host_id_to_le_bytes(&boot_identity.host_id)?;
    let actual = fs::read("/etc/hostid").context("reading /etc/hostid")?;
    ensure!(
        actual.as_slice() == expected.as_slice(),
        "/etc/hostid bytes {:?} != expected {:?}",
        actual,
        expected
    );
    Ok(())
}

#[derive(Debug, Clone)]
pub struct VerifiedCurrentMounts {
    pub seed_sha256: String,
    pub config_mount: PathBuf,
}

/// Cryptographically authenticates the current generation's `seed.json` under
/// `/run/loam/current` and verifies all three live product mounts (`base`,
/// `apps`, `config`) against signed digests, `/proc/self/mountinfo`,
/// `/run/loam/mounts.json`, and live `STATX_MNT_ID_UNIQUE` (`M3_SPEC.md` §6.4, `S8`).
pub(crate) fn verify_current_product_mounts(
    anchor: &TrustAnchor,
    min_policy_epoch: u64,
    expected_seed_sha256: &str,
) -> Result<VerifiedCurrentMounts> {
    let (seed_sha256, seed, apps_mount, config_mount) = resolve_and_verify_current_generation(
        Path::new(RUN_LOAM_ROOT),
        &anchor.pubkey,
        &anchor.expectation,
        min_policy_epoch,
        &anchor.boot_ctx.boot_id,
        &anchor.boot_ctx.base_erofs_verity_digest,
        expected_seed_sha256,
        true,
    )?;

    let registry = load_verified_mount_registry(&anchor.live_kboot)?;
    verify_registered_mount_provenance(
        "base",
        &seed.products.base.erofs_verity_digest,
        Path::new("/usr"),
        &registry,
    )
    .context("verifying current base (/usr) mount provenance")?;
    verify_registered_mount_provenance(
        "apps",
        &seed.products.apps.erofs_verity_digest,
        &apps_mount,
        &registry,
    )
    .context("verifying current apps mount provenance")?;
    verify_registered_mount_provenance(
        "config",
        &seed.products.config.erofs_verity_digest,
        &config_mount,
        &registry,
    )
    .context("verifying current config mount provenance")?;

    Ok(VerifiedCurrentMounts {
        seed_sha256,
        config_mount,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_and_verify_current_generation(
    run_loam_root: &Path,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
    min_policy_epoch: u64,
    expected_boot_id: &str,
    expected_base_verity_digest: &str,
    expected_seed_sha256: &str,
    require_root_owned: bool,
) -> Result<(String, SeedManifest, PathBuf, PathBuf)> {
    let current_link = run_loam_root.join("current");
    let cur_meta = fs::symlink_metadata(&current_link)
        .with_context(|| format!("lstat {}", current_link.display()))?;
    ensure!(
        cur_meta.file_type().is_symlink(),
        "{} must be a symlink",
        current_link.display()
    );
    if require_root_owned {
        ensure!(
            cur_meta.uid() == 0 && cur_meta.gid() == 0,
            "{} must be root-owned",
            current_link.display()
        );
    }

    let cur_target = fs::read_link(&current_link)
        .with_context(|| format!("readlink {}", current_link.display()))?;
    let expected_gen_prefix = run_loam_root.join("generations");
    let seed_rel = cur_target.strip_prefix(&expected_gen_prefix).map_err(|_| {
        anyhow::anyhow!(
            "{} points to '{}', expected under '{}'",
            current_link.display(),
            cur_target.display(),
            expected_gen_prefix.display()
        )
    })?;
    let seed_hex = seed_rel
        .to_str()
        .filter(|s| !s.contains('/'))
        .with_context(|| format!("invalid generation target '{}'", cur_target.display()))?;
    validate_raw_sha256(
        expected_seed_sha256,
        "expected current generation seed_sha256",
    )?;
    validate_raw_sha256(seed_hex, "current generation seed_sha256")?;
    ensure!(
        seed_hex == expected_seed_sha256,
        "/run/loam/current points to seed '{seed_hex}', expected authorized seed '{expected_seed_sha256}'"
    );

    let gen_dir = expected_gen_prefix.join(expected_seed_sha256);
    let seed_bytes = if require_root_owned {
        read_confined_root_owned_file_under(&gen_dir, Path::new("seed.json"))
            .context("reading authenticated current generation seed.json")?
    } else {
        fs::read(gen_dir.join("seed.json")).context("reading generation seed.json")?
    };
    ensure!(
        sha256_hex(&seed_bytes) == expected_seed_sha256,
        "generation seed.json sha256 mismatch for '{expected_seed_sha256}'"
    );
    let policy = AuthPolicy {
        format: 1,
        min_policy_epoch,
        authorized_seeds: Some(vec![expected_seed_sha256.to_string()]),
    };
    let seed = verify_seed(
        &seed_bytes,
        expected_seed_sha256,
        pubkey,
        expectation,
        Some(&policy),
    )
    .map_err(|e| {
        anyhow::anyhow!("authenticating current generation seed '{expected_seed_sha256}': {e}")
    })?;
    ensure!(
        seed.products.base.erofs_verity_digest == expected_base_verity_digest,
        "current generation seed base digest '{}' != booted '{}'",
        seed.products.base.erofs_verity_digest,
        expected_base_verity_digest
    );
    let computed_boot_id = compute_boot_id(&seed)?;
    ensure!(
        computed_boot_id == expected_boot_id,
        "current generation seed boot_id '{computed_boot_id}' != booted '{expected_boot_id}'"
    );

    let expected_apps =
        expected_product_mount_path("apps", &seed.products.apps.erofs_verity_digest)?;
    let expected_config =
        expected_product_mount_path("config", &seed.products.config.erofs_verity_digest)?;
    verify_gen_product_symlink(&gen_dir.join("apps"), &expected_apps, require_root_owned)?;
    verify_gen_product_symlink(
        &gen_dir.join("config"),
        &expected_config,
        require_root_owned,
    )?;
    Ok((seed_hex.to_string(), seed, expected_apps, expected_config))
}

fn verify_gen_product_symlink(
    link_path: &Path,
    expected_target: &Path,
    require_root_owned: bool,
) -> Result<()> {
    let meta = fs::symlink_metadata(link_path)
        .with_context(|| format!("lstat {}", link_path.display()))?;
    ensure!(
        meta.file_type().is_symlink(),
        "{} must be a symlink",
        link_path.display()
    );
    if require_root_owned {
        ensure!(
            meta.uid() == 0 && meta.gid() == 0,
            "{} must be root-owned",
            link_path.display()
        );
    }
    let target =
        fs::read_link(link_path).with_context(|| format!("readlink {}", link_path.display()))?;
    ensure!(
        target == expected_target,
        "{} points to '{}', expected signed digest mount '{}'",
        link_path.display(),
        target.display(),
        expected_target.display()
    );
    Ok(())
}

/// Reads and validates `boot.json` from an already mount-provenance-verified
/// concrete config directory (`/opt/loam/configs/<hex>`).
pub fn read_authenticated_boot_inventory_from(config_mount: &Path) -> Result<BootInventory> {
    read_boot_inventory_from(config_mount, true)
}

fn read_boot_inventory_from(config_dir: &Path, require_root_owned: bool) -> Result<BootInventory> {
    let raw = if require_root_owned {
        read_confined_root_owned_file_under(config_dir, Path::new("boot.json"))
            .context("reading authenticated boot.json from verified config mount")?
    } else {
        fs::read(config_dir.join("boot.json")).context("reading boot.json")?
    };
    let inv: BootInventory =
        serde_json::from_slice(&raw).context("parsing authenticated boot.json")?;
    inv.validate()?;
    Ok(inv)
}

/// Checks every `BootBlocker` unit declared in `/etc/loam/boot.json`. Any unit
/// in `active`, `activating`, or `reloading` state fails closed with
/// `E_BOOT_BLOCKED` (`M3_SPEC.md` §6.4).
pub fn check_boot_blockers_inactive(inv: &BootInventory) -> Result<()> {
    let mut busy = Vec::new();
    for unit in &inv.runners {
        let out = Command::new("/usr/bin/systemctl")
            .args(["show", "--property=ActiveState", "--value", unit])
            .output()
            .with_context(|| format!("querying ActiveState for BootBlocker '{unit}'"))?;
        ensure!(
            out.status.success(),
            "systemctl show ActiveState {unit} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if matches!(state.as_str(), "active" | "activating" | "reloading") {
            busy.push(format!("{unit}={state}"));
        }
    }
    if !busy.is_empty() {
        bail!(
            "E_BOOT_BLOCKED: active BootBlocker units block trial reboot ({})",
            busy.join(", ")
        );
    }
    Ok(())
}

/// Verifies every critical health probe declared under `config_mount/health.d/*.json`
/// is active and its Unix socket accepts connections, waiting up to `wait_budget`.
pub fn verify_critical_health_probes_in(
    config_mount: &Path,
    wait_budget: Duration,
) -> Result<Vec<String>> {
    let probes = read_health_probes_from(config_mount, true)?;
    let deadline = Instant::now() + wait_budget;
    let mut verified = Vec::with_capacity(probes.len());
    for probe in probes {
        loop {
            let unit_ok = Command::new("/usr/bin/systemctl")
                .args(["is-active", "--quiet", &probe.unit])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let sock_ok = UnixStream::connect(&probe.socket).is_ok();
            if unit_ok && sock_ok {
                verified.push(probe.name);
                break;
            }
            if Instant::now() >= deadline {
                bail!(
                    "critical health probe '{}' failed (unit '{}' active={}, socket '{}' connectable={})",
                    probe.name,
                    probe.unit,
                    unit_ok,
                    probe.socket,
                    sock_ok
                );
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(verified)
}

fn read_health_probes_from(
    config_dir: &Path,
    require_root_owned: bool,
) -> Result<Vec<HealthProbeInventory>> {
    let health_dir = config_dir.join("health.d");
    if !health_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&health_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") {
            names.push(name);
        }
    }
    names.sort();

    let mut probes = Vec::with_capacity(names.len());
    for name in names {
        let rel = Path::new("health.d").join(&name);
        let raw = if require_root_owned {
            read_confined_root_owned_file_under(config_dir, &rel)
                .with_context(|| format!("reading authenticated {}", rel.display()))?
        } else {
            fs::read(config_dir.join(&rel))?
        };
        let probe: HealthProbeInventory =
            serde_json::from_slice(&raw).with_context(|| format!("parsing {}", rel.display()))?;
        probe.validate()?;
        probes.push(probe);
    }
    Ok(probes)
}

/// Verifies offline network reachability when `inv.network_probe` is configured
/// in `/etc/loam/boot.json` (`M3_SPEC.md` §6.4).
pub fn verify_network_reachability(inv: &BootInventory) -> Result<Option<String>> {
    let Some(spec) = inv.network_probe.as_ref() else {
        return Ok(None);
    };
    verify_network_probe_spec(spec, Path::new("/sys/class/net"))?;
    Ok(Some(spec.tcp_addr.clone()))
}

fn verify_network_probe_spec(spec: &NetworkProbeSpec, sys_net_root: &Path) -> Result<()> {
    spec.validate()?;
    let addr: SocketAddr = spec
        .tcp_addr
        .parse()
        .with_context(|| format!("parsing network_probe.tcp_addr '{}'", spec.tcp_addr))?;
    let total_budget = Duration::from_millis(spec.timeout_ms);
    let deadline = Instant::now() + total_budget;

    loop {
        let last_err = if spec.require_non_loopback && !has_up_non_loopback_nic(sys_net_root)? {
            format!(
                "network reachability probe failed: no non-loopback NIC is up in {}",
                sys_net_root.display()
            )
        } else {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(100));
            match TcpStream::connect_timeout(&addr, remaining) {
                Ok(stream) => {
                    let local = stream
                        .local_addr()
                        .context("reading network probe local socket address")?;
                    if spec.require_non_loopback && local.ip().is_loopback() {
                        bail!(
                            "network reachability probe routed via loopback local address {}",
                            local.ip()
                        );
                    }
                    return Ok(());
                }
                Err(e) => {
                    format!(
                        "network reachability probe failed connecting to {}: {e}",
                        spec.tcp_addr
                    )
                }
            }
        };
        if Instant::now() >= deadline {
            bail!("{last_err}");
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn has_up_non_loopback_nic(sys_net_root: &Path) -> Result<bool> {
    let entries = fs::read_dir(sys_net_root)
        .with_context(|| format!("reading {}", sys_net_root.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }
        let dir = entry.path();
        let oper = fs::read_to_string(dir.join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let carrier = fs::read_to_string(dir.join("carrier"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if oper == "up" || carrier == "1" {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::seed::{
        AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence, SeedProducts,
        StateProduct, UnsignedSeedManifest, generate_ed25519_keypair, sign_seed,
    };
    use std::collections::BTreeMap;
    use std::net::TcpListener;
    use std::os::unix::fs::symlink;

    fn test_dir(tag: &str) -> PathBuf {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("probes-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn network_probe_connects_to_live_listener_and_rejects_unreachable_and_loopback_mismatch() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = listener.local_addr().unwrap();

        let sys_net = test_dir("sysnet");
        fs::create_dir_all(sys_net.join("lo")).unwrap();
        fs::write(sys_net.join("lo/operstate"), "unknown\n").unwrap();

        let ok_spec = NetworkProbeSpec {
            tcp_addr: live_addr.to_string(),
            timeout_ms: 1000,
            require_non_loopback: false,
        };
        verify_network_probe_spec(&ok_spec, &sys_net).unwrap();

        let bad_loop = NetworkProbeSpec {
            tcp_addr: live_addr.to_string(),
            timeout_ms: 1000,
            require_non_loopback: true,
        };
        assert!(verify_network_probe_spec(&bad_loop, &sys_net).is_err());

        let no_nic = NetworkProbeSpec {
            tcp_addr: "192.0.2.1:18080".into(),
            timeout_ms: 200,
            require_non_loopback: true,
        };
        let err = verify_network_probe_spec(&no_nic, &sys_net).unwrap_err();
        assert!(format!("{err:#}").contains("no non-loopback NIC"));

        drop(listener);
        let dead_spec = NetworkProbeSpec {
            tcp_addr: live_addr.to_string(),
            timeout_ms: 500,
            require_non_loopback: false,
        };
        assert!(verify_network_probe_spec(&dead_spec, &sys_net).is_err());

        let _ = fs::remove_dir_all(&sys_net);
    }

    fn sample_signed_seed_fixture(
        base_h: &str,
        apps_h: &str,
        cfg_h: &str,
    ) -> ([u8; 32], SeedManifest, Vec<u8>, String) {
        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let abi_h = "4".repeat(64);
        let (seed, seed_bytes, seed_sha) = sign_seed(
            UnsignedSeedManifest {
                format: 1,
                target: "x86_64-linux-gnu".into(),
                host: "m1-lab".into(),
                policy_epoch: 1,
                products: SeedProducts {
                    base: BaseProduct {
                        erofs_verity_digest: format!("fsverity-sha256:{base_h}"),
                        image_format: EROFS_IMAGE_FORMAT.into(),
                        kernel_sha256: format!("sha256:{abi_h}"),
                        initrd_sha256: format!("sha256:{abi_h}"),
                        abi_id: format!("sha256:{abi_h}"),
                        microcode_sha256: None,
                        cmdline_policy: None,
                    },
                    apps: AppsProduct {
                        erofs_verity_digest: format!("fsverity-sha256:{apps_h}"),
                        image_format: EROFS_IMAGE_FORMAT.into(),
                        requires_base: format!("sha256:{abi_h}"),
                        entries: BTreeMap::new(),
                    },
                    config: ConfigProduct {
                        erofs_verity_digest: format!("fsverity-sha256:{cfg_h}"),
                        image_format: EROFS_IMAGE_FORMAT.into(),
                        boot_critical_digest: format!("sha256:{abi_h}"),
                    },
                    state: StateProduct {
                        digest: format!("sha256:{abi_h}"),
                    },
                },
                evidence: SeedEvidence {
                    host_git_rev: None,
                    lock_sha256: format!("sha256:{abi_h}"),
                    built_at: "2026-12-31T00:00:00Z".into(),
                },
            },
            &sk,
            "k1",
        )
        .unwrap();
        (pk, seed, seed_bytes, seed_sha)
    }

    #[test]
    fn resolve_current_generation_binds_symlinks_to_signed_seed_digests() {
        let root = test_dir("gen-signed");
        let run_root = root.join("run/loam");
        let base_h = "1".repeat(64);
        let apps_h = "2".repeat(64);
        let cfg_h = "3".repeat(64);
        let (pk, seed, seed_bytes, seed_sha) = sample_signed_seed_fixture(&base_h, &apps_h, &cfg_h);
        let boot_id = compute_boot_id(&seed).unwrap();
        let exp = TrustExpectation {
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
        };

        let gen_dir = run_root.join("generations").join(&seed_sha);
        fs::create_dir_all(&gen_dir).unwrap();
        fs::write(gen_dir.join("seed.json"), &seed_bytes).unwrap();
        symlink(&gen_dir, run_root.join("current")).unwrap();
        symlink(format!("/opt/loam/apps/{apps_h}"), gen_dir.join("apps")).unwrap();
        symlink(format!("/opt/loam/configs/{cfg_h}"), gen_dir.join("config")).unwrap();

        let (resolved_sha, _, apps_p, cfg_p) = resolve_and_verify_current_generation(
            &run_root,
            &pk,
            &exp,
            1,
            &boot_id,
            &format!("fsverity-sha256:{base_h}"),
            &seed_sha,
            false,
        )
        .unwrap();
        assert_eq!(resolved_sha, seed_sha);
        assert_eq!(apps_p, PathBuf::from(format!("/opt/loam/apps/{apps_h}")));
        assert_eq!(cfg_p, PathBuf::from(format!("/opt/loam/configs/{cfg_h}")));

        // S8: A different signed (unconfirmed) generation MUST be rejected when
        // expected_seed_sha256 is bound to the active deployment's current_confirmed.
        let other_expected = "9".repeat(64);
        assert!(
            resolve_and_verify_current_generation(
                &run_root,
                &pk,
                &exp,
                1,
                &boot_id,
                &format!("fsverity-sha256:{base_h}"),
                &other_expected,
                false,
            )
            .is_err()
        );

        // Substituting a different syntactically valid config digest symlink MUST fail!
        fs::remove_file(gen_dir.join("config")).unwrap();
        symlink(
            format!("/opt/loam/configs/{}", "f".repeat(64)),
            gen_dir.join("config"),
        )
        .unwrap();
        assert!(
            resolve_and_verify_current_generation(
                &run_root,
                &pk,
                &exp,
                1,
                &boot_id,
                &format!("fsverity-sha256:{base_h}"),
                &seed_sha,
                false,
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&root);
    }
}
