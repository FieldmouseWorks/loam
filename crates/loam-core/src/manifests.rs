//! Shared boot-context, mount-registry, and reserved recovery unit contracts
//! (`M2_SPEC.md` §3.4 & §4.2).

use std::collections::BTreeMap;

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
];

/// Static trusted base unit templates & boot verifier installed under
/// `/usr/lib/systemd/system/`.
pub const STATIC_TRUSTED_BASE_UNITS: &[&str] = &[
    "loam-revert@.service",
    "loam-revert-escalate@.service",
    "loam-boot-verify.service",
];

/// Reserved bare/future unit names that must remain `LoadState == "not-found"`
/// in M2.
pub const FORBIDDEN_BARE_RESERVED_UNITS: &[&str] = &[
    "loam-boot-settle.service",
    "loam-revert.service",
    "loam-revert.timer",
    "loam-revert-escalate.service",
    "loam-revert-escalate.timer",
    "loam-switch-activate.service",
];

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

/// Read-only runtime boot context written by `loam-init` inside
/// `/run/loam/trust/boot-context.json` before `switch_root` (`M2_SPEC.md` §3.4).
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
    pub persist_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_trial_id: Option<String>,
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
            "loam-boot-verify.service",
        ] {
            assert!(is_reserved_recovery_name(bad), "expected reserved: {bad}");
        }
        for ok in ["m1-probe.service", "loam-probe.service", "loam.service"] {
            assert!(!is_reserved_recovery_name(ok), "unexpected reserved: {ok}");
        }
    }
}
