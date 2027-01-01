//! Shared boot-context, mount-registry, and reserved recovery unit contracts
//! (`M2_SPEC.md` §3.4 & §4.2).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const BOOT_CONTEXT_SCHEMA: u32 = 1;
pub const BOOT_VERIFY_SCHEMA: u32 = 1;
pub const MOUNT_REGISTRY_SCHEMA: u32 = 1;

/// Mandatory boot-critical vendor masks projected into `/run/systemd/system`
/// by `loam-init` BEFORE PID 1 runs `sysinit.target` (`M2_SPEC.md` §3.4, `R2-8`).
pub const BOOT_CRITICAL_MASKS: &[&str] = &[
    "getty@tty1.service",
    "serial-getty@ttyS0.service",
    "systemd-firstboot.service",
    "systemd-sysusers.service",
];

/// Reserved recovery & boot-verification unit prefixes prohibited from
/// candidate ownership, drop-ins, aliases, masks, and dependency edges.
pub const RESERVED_RECOVERY_PREFIXES: &[&str] = &[
    "loam-revert",
    "loam-switch-activate",
    "loam-boot-settle",
    "loam-boot-verify",
    "loam-trial-watchdog",
];

/// Static trusted base unit templates & boot services installed under
/// `/usr/lib/systemd/system/` (`M3_SPEC.md` §6.3).
pub const STATIC_TRUSTED_BASE_UNITS: &[&str] = &[
    "loam-revert@.service",
    "loam-revert-escalate@.service",
    "loam-boot-verify.service",
    "loam-boot-settle.service",
    "loam-trial-watchdog.timer",
    "loam-boot-settle-timeout.service",
];

/// Reserved bare/future unit names that must remain `LoadState == "not-found"`.
pub const FORBIDDEN_BARE_RESERVED_UNITS: &[&str] = &[
    "loam-trial-watchdog.service",
    "loam-revert.service",
    "loam-revert.timer",
    "loam-revert-escalate.service",
    "loam-revert-escalate.timer",
    "loam-switch-activate.service",
];

pub const WATCHDOG_SYSTEM_CONF_FILENAME: &str = "10-loam-watchdog.conf";
pub const TRIAL_DEADLINE_DROPIN_DIR: &str = "loam-trial-watchdog.timer.d";
pub const TRIAL_DEADLINE_DROPIN_FILENAME: &str = "10-deadline.conf";
pub const PENDING_TRIAL_MARKER_FILENAME: &str = "pending-trial";

/// Returns true if `unit_or_dropin` targets any reserved recovery prefix
/// (unit, `@` template, instance, drop-in dir `.d`, or alias).
pub fn is_reserved_recovery_name(name: &str) -> bool {
    RESERVED_RECOVERY_PREFIXES.iter().any(|prefix| {
        name == *prefix
            || name.starts_with(&format!("{prefix}."))
            || name.starts_with(&format!("{prefix}@"))
            || name.starts_with(&format!("{prefix}-"))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BootMode {
    Boot,
    Seed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BootSelection {
    Confirmed,
    PendingTrial,
    FallbackPrevious,
    FallbackPinned,
    DirectSeed,
}

/// Optional initrd-injected KVM verification probe unit recorded inside the
/// read-only `/run/loam/trust/boot-context.json` (`None` on all production boots).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedInitrdProbe {
    pub unit_name: String,
    pub unit_sha256: String,
    pub ordered_after_service: String,
    #[serde(default)]
    pub wanted_by_basic: bool,
}

/// Identity-pinned hardware watchdog resolved and armed by `loam-init` before
/// `switch_root` (`M3_SPEC.md` §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveWatchdogContext {
    pub driver: String,
    pub identity: String,
    pub dev_path: String,
    pub major: u32,
    pub minor: u32,
    pub runtime_timeout_secs: u32,
    pub system_conf_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWatchdogDevice {
    pub sysfs_name: String,
    pub dev_path: String,
    pub major: u32,
    pub minor: u32,
    pub identity: String,
}

/// Scans `sys_watchdog_root` (normally `/sys/class/watchdog`) for `watchdog<N>`
/// entries whose trimmed `identity` file exactly equals `expected_identity`.
/// Requires **exactly one** matching device and parses its `dev` (`major:minor`).
pub fn resolve_watchdog_sysfs_dir(
    sys_watchdog_root: &Path,
    expected_identity: &str,
) -> Result<ResolvedWatchdogDevice> {
    ensure!(
        !expected_identity.trim().is_empty(),
        "expected watchdog identity must not be empty"
    );
    let mut entries: Vec<String> = fs::read_dir(sys_watchdog_root)
        .with_context(|| format!("reading watchdog class dir {}", sys_watchdog_root.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.strip_prefix("watchdog")
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    entries.sort();

    let mut matches = Vec::new();
    let mut observed = Vec::new();
    for name in entries {
        let dir = sys_watchdog_root.join(&name);
        let id_raw = match fs::read_to_string(dir.join("identity")) {
            Ok(s) => s.trim().to_string(),
            Err(_) => continue,
        };
        observed.push(format!("{name}={id_raw:?}"));
        if id_raw != expected_identity {
            continue;
        }
        let dev_raw = fs::read_to_string(dir.join("dev"))
            .with_context(|| format!("reading {}/dev", dir.display()))?;
        let (maj_str, min_str) = dev_raw
            .trim()
            .split_once(':')
            .with_context(|| format!("invalid watchdog dev string '{}'", dev_raw.trim()))?;
        let major: u32 = maj_str
            .parse()
            .with_context(|| format!("invalid watchdog major '{maj_str}'"))?;
        let minor: u32 = min_str
            .parse()
            .with_context(|| format!("invalid watchdog minor '{min_str}'"))?;
        matches.push(ResolvedWatchdogDevice {
            dev_path: format!("/dev/{name}"),
            sysfs_name: name,
            major,
            minor,
            identity: id_raw,
        });
    }

    match matches.len() {
        1 => Ok(matches.pop().expect("len 1")),
        0 => bail!(
            "no watchdog in {} matched identity {:?} (observed: [{}])",
            sys_watchdog_root.display(),
            expected_identity,
            observed.join(", ")
        ),
        n => bail!(
            "ambiguous watchdog identity {:?}: matched {n} devices in {} ({:?})",
            expected_identity,
            sys_watchdog_root.display(),
            matches
                .iter()
                .map(|m| m.sysfs_name.as_str())
                .collect::<Vec<_>>()
        ),
    }
}

/// Deterministic `/run/systemd/system.conf.d/10-loam-watchdog.conf` contents
/// shared by `loam-init` and runtime verification (`M3_SPEC.md` §5.1, §6.3).
pub fn render_watchdog_system_conf(dev_path: &str, runtime_timeout_secs: u32) -> String {
    format!("[Manager]\nWatchdogDevice={dev_path}\nRuntimeWatchdogSec={runtime_timeout_secs}s\n")
}

/// Deterministic `/run/systemd/system/loam-trial-watchdog.timer.d/10-deadline.conf`
/// contents resetting `OnBootSec=` before setting the target deadline (`M3_SPEC.md` §6.3).
pub fn render_trial_deadline_dropin(ceil_secs: u64) -> String {
    format!("[Timer]\nOnBootSec=\nOnBootSec={ceil_secs}s\n")
}

/// Read-only runtime boot context written by `loam-init` inside
/// `/run/loam/trust/boot-context.json` before `switch_root` (`M2_SPEC.md` §3.4,
/// `M3_SPEC.md` §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootContext {
    pub schema: u32,
    pub boot_mode: BootMode,
    pub boot_selection: BootSelection,
    pub boot_id: String,
    pub kernel_boot_id: String,
    pub booted_seed_sha256: String,
    pub base_erofs_verity_digest: String,
    pub base_abi_id: String,
    pub boot_critical_digest: String,
    pub state_digest: String,
    pub store_repo_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_rw_repo_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_trial_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_consumed_mono_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_deadline_mono_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchdog: Option<ActiveWatchdogContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_deadline_dropin_sha256: Option<String>,
    pub boot_critical_masks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_initrd_probe: Option<TrustedInitrdProbe>,
}

/// Atomic boot-verification result published by `loam-boot-verify.service` at
/// `/run/loam/boot-verify-result.json` (`M2_SPEC.md` §4.1, `R3-15`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootVerifyResult {
    pub schema: u32,
    pub ok: bool,
    pub kernel_boot_id: String,
    pub boot_id: String,
    pub booted_seed_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedMountRecord {
    pub kind: String,
    pub erofs_verity_digest: String,
    pub mnt_id_unique: u64,
}

/// Provenance registry of verified `composefs` mounts seeded by `loam-init` at
/// `/run/loam/mounts.json` using non-reusable 64-bit `STATX_MNT_ID_UNIQUE`
/// (`M2_SPEC.md` §3.4, `R2-11`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedMountRegistry {
    pub schema: u32,
    pub kernel_boot_id: String,
    pub mounts: BTreeMap<String, VerifiedMountRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_recovery_prefix_matching_covers_templates_instances_and_dropins() {
        for bad in [
            "loam-revert.service",
            "loam-revert@.service",
            "loam-revert@abc.timer",
            "loam-revert-escalate@abc.service",
            "loam-revert@.service.d",
            "loam-switch-activate@abc.service",
            "loam-boot-settle.service",
            "loam-boot-settle-timeout.service",
            "loam-boot-verify.service",
            "loam-trial-watchdog.timer",
            "loam-trial-watchdog.timer.d",
        ] {
            assert!(is_reserved_recovery_name(bad), "expected reserved: {bad}");
        }
        for ok in ["m1-probe.service", "loam-probe.service", "loam.service"] {
            assert!(!is_reserved_recovery_name(ok), "unexpected reserved: {ok}");
        }
    }

    #[test]
    fn resolve_watchdog_sysfs_handles_reversed_enumeration_and_negatives() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("loam-wdt-test-{}-{nanos}", std::process::id()));
        fs::create_dir_all(root.join("watchdog0")).unwrap();
        fs::create_dir_all(root.join("watchdog1")).unwrap();
        fs::write(root.join("watchdog0/identity"), "Software Watchdog\n").unwrap();
        fs::write(root.join("watchdog0/dev"), "248:0\n").unwrap();
        fs::write(root.join("watchdog1/identity"), "i6300ESB timer\n").unwrap();
        fs::write(root.join("watchdog1/dev"), "248:1\n").unwrap();

        // Reversed enumeration must resolve /dev/watchdog1 (not hardcoded /dev/watchdog0).
        let dev = resolve_watchdog_sysfs_dir(&root, "i6300ESB timer").unwrap();
        assert_eq!(dev.sysfs_name, "watchdog1");
        assert_eq!(dev.dev_path, "/dev/watchdog1");
        assert_eq!((dev.major, dev.minor), (248, 1));

        // Driver-name-only lookup must fail closed.
        assert!(resolve_watchdog_sysfs_dir(&root, "i6300esb").is_err());

        // Ambiguous duplicate identity must fail closed.
        fs::create_dir_all(root.join("watchdog2")).unwrap();
        fs::write(root.join("watchdog2/identity"), "i6300ESB timer\n").unwrap();
        fs::write(root.join("watchdog2/dev"), "248:2\n").unwrap();
        assert!(resolve_watchdog_sysfs_dir(&root, "i6300ESB timer").is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
