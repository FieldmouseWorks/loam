//! Authenticated runtime probes driven by `/run/loam/current/config/boot.json`
//! and `/run/loam/current/config/health.d/*.json` (`M3_SPEC.md` §2, §6.4):
//! - `BootBlocker` unit check (`loam-boot trial`),
//! - Critical health unit & Unix-socket checks (`loam-boot settle`),
//! - Offline non-loopback network reachability probe (`loam-boot settle`).

use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_auth::validate_raw_sha256;
use loam_core::boot_trial::{BootInventory, HealthProbeInventory, NetworkProbeSpec};
use loam_core::durable::read_confined_root_owned_file_under;

const RUN_LOAM_ROOT_DIR: &str = "/run/loam";
const OPT_LOAM_CONFIGS_DIR: &str = "/opt/loam/configs";

/// Securely resolves `/run/loam/current` -> `/run/loam/generations/<seed_hex>`
/// -> `/opt/loam/configs/<cfg_hex>` into the concrete root-owned verified
/// config mountpoint directory so `read_confined_root_owned_file_under`
/// (`O_NOFOLLOW`) operates strictly on the concrete EROFS mountpoint rather
/// than the `/run/loam/current/config` symlink chain.
fn resolve_authenticated_config_dir(
    run_loam_root: &Path,
    opt_configs_root: &Path,
    expected_seed_sha256: Option<&str>,
    require_root_owned: bool,
) -> Result<PathBuf> {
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
    validate_raw_sha256(seed_hex, "current generation seed_sha256")?;
    if let Some(exp) = expected_seed_sha256 {
        ensure!(
            seed_hex == exp,
            "/run/loam/current points to seed '{seed_hex}', expected '{exp}'"
        );
    }

    let gen_dir = expected_gen_prefix.join(seed_hex);
    let gen_meta =
        fs::symlink_metadata(&gen_dir).with_context(|| format!("lstat {}", gen_dir.display()))?;
    ensure!(
        gen_meta.file_type().is_dir(),
        "{} must be a directory",
        gen_dir.display()
    );
    if require_root_owned {
        ensure!(
            gen_meta.uid() == 0 && (gen_meta.mode() & 0o022) == 0,
            "{} must be root-owned and non-writable",
            gen_dir.display()
        );
    }

    let cfg_link = gen_dir.join("config");
    let cfg_meta =
        fs::symlink_metadata(&cfg_link).with_context(|| format!("lstat {}", cfg_link.display()))?;
    ensure!(
        cfg_meta.file_type().is_symlink(),
        "{} must be a symlink",
        cfg_link.display()
    );
    if require_root_owned {
        ensure!(
            cfg_meta.uid() == 0 && cfg_meta.gid() == 0,
            "{} must be root-owned",
            cfg_link.display()
        );
    }

    let cfg_target =
        fs::read_link(&cfg_link).with_context(|| format!("readlink {}", cfg_link.display()))?;
    let cfg_rel = cfg_target.strip_prefix(opt_configs_root).map_err(|_| {
        anyhow::anyhow!(
            "{} points to '{}', expected under '{}'",
            cfg_link.display(),
            cfg_target.display(),
            opt_configs_root.display()
        )
    })?;
    let cfg_hex = cfg_rel
        .to_str()
        .filter(|s| !s.contains('/'))
        .with_context(|| format!("invalid config mount target '{}'", cfg_target.display()))?;
    validate_raw_sha256(cfg_hex, "current config erofs_verity_digest")?;
    Ok(opt_configs_root.join(cfg_hex))
}

/// Reads and validates the authenticated `boot.json` inventory from the
/// concrete verified config EROFS mount referenced by `/run/loam/current/config`.
pub fn read_authenticated_boot_inventory() -> Result<BootInventory> {
    read_authenticated_boot_inventory_for_seed(None)
}

/// Reads and validates `boot.json`, additionally asserting that
/// `/run/loam/current` targets `expected_seed_sha256` when provided.
pub fn read_authenticated_boot_inventory_for_seed(
    expected_seed_sha256: Option<&str>,
) -> Result<BootInventory> {
    let config_dir = resolve_authenticated_config_dir(
        Path::new(RUN_LOAM_ROOT_DIR),
        Path::new(OPT_LOAM_CONFIGS_DIR),
        expected_seed_sha256,
        true,
    )?;
    read_boot_inventory_from(&config_dir, true)
}

fn read_boot_inventory_from(config_dir: &Path, require_root_owned: bool) -> Result<BootInventory> {
    let raw = if require_root_owned {
        read_confined_root_owned_file_under(config_dir, Path::new("boot.json"))
            .context("reading authenticated /run/loam/current/config/boot.json")?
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

/// Verifies every critical health probe declared under
/// `/run/loam/current/config/health.d/*.json` is active and its Unix socket
/// accepts connections, waiting up to `wait_budget` (clamped by trial deadline).
pub fn verify_critical_health_probes(
    expected_seed_sha256: Option<&str>,
    wait_budget: Duration,
) -> Result<Vec<String>> {
    let config_dir = resolve_authenticated_config_dir(
        Path::new(RUN_LOAM_ROOT_DIR),
        Path::new(OPT_LOAM_CONFIGS_DIR),
        expected_seed_sha256,
        true,
    )?;
    let probes = read_health_probes_from(&config_dir, true)?;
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
/// in `/etc/loam/boot.json` (`M3_SPEC.md` §6.4):
/// - If `require_non_loopback == true`: verifies at least one non-loopback NIC
///   is up in `/sys/class/net/`, connects to `tcp_addr` within `timeout_ms`,
///   and verifies `local_addr().ip()` is non-loopback.
/// - Returns `Ok(None)` when no network probe is declared.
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
    use std::net::TcpListener;
    use std::path::PathBuf;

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

        // Loopback listener passes when require_non_loopback=false.
        let ok_spec = NetworkProbeSpec {
            tcp_addr: live_addr.to_string(),
            timeout_ms: 1000,
            require_non_loopback: false,
        };
        verify_network_probe_spec(&ok_spec, &sys_net).unwrap();

        // Loopback target MUST be rejected when require_non_loopback=true.
        let bad_loop = NetworkProbeSpec {
            tcp_addr: live_addr.to_string(),
            timeout_ms: 1000,
            require_non_loopback: true,
        };
        assert!(verify_network_probe_spec(&bad_loop, &sys_net).is_err());

        // Non-loopback target MUST fail when only `lo` exists.
        let no_nic = NetworkProbeSpec {
            tcp_addr: "192.0.2.1:18080".into(),
            timeout_ms: 200,
            require_non_loopback: true,
        };
        let err = verify_network_probe_spec(&no_nic, &sys_net).unwrap_err();
        assert!(format!("{err:#}").contains("no non-loopback NIC"));

        // Drop listener -> unreachable port fails cleanly.
        drop(listener);
        let dead_spec = NetworkProbeSpec {
            tcp_addr: live_addr.to_string(),
            timeout_ms: 500,
            require_non_loopback: false,
        };
        assert!(verify_network_probe_spec(&dead_spec, &sys_net).is_err());

        let _ = fs::remove_dir_all(&sys_net);
    }

    #[test]
    fn resolve_authenticated_config_dir_follows_validated_symlinks_and_rejects_escape() {
        use std::os::unix::fs::symlink;

        let root = test_dir("cfg-resolve");
        let run_root = root.join("run/loam");
        let opt_cfg = root.join("opt/loam/configs");
        let seed_hex = "a".repeat(64);
        let cfg_hex = "b".repeat(64);
        let gen_dir = run_root.join("generations").join(&seed_hex);
        let cfg_dir = opt_cfg.join(&cfg_hex);
        fs::create_dir_all(&gen_dir).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("boot.json"),
            r#"{"format":1,"runners":["r1.service"]}"#,
        )
        .unwrap();
        symlink(&gen_dir, run_root.join("current")).unwrap();
        symlink(&cfg_dir, gen_dir.join("config")).unwrap();

        let resolved =
            resolve_authenticated_config_dir(&run_root, &opt_cfg, Some(&seed_hex), false).unwrap();
        assert_eq!(resolved, cfg_dir);
        let inv = read_boot_inventory_from(&resolved, false).unwrap();
        assert_eq!(inv.runners, vec!["r1.service"]);

        // Wrong expected seed must fail.
        assert!(
            resolve_authenticated_config_dir(&run_root, &opt_cfg, Some(&"c".repeat(64)), false)
                .is_err()
        );

        // Escaped config symlink outside opt_configs_root must fail.
        let _ = fs::remove_file(gen_dir.join("config"));
        symlink(root.join("evil"), gen_dir.join("config")).unwrap();
        assert!(resolve_authenticated_config_dir(&run_root, &opt_cfg, None, false).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
