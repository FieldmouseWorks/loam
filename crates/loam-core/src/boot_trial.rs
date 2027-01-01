//! Shared M3 trial-boot, locking, failure-log, GC pin-root, and detached
//! signed `RescueManifest` contracts (`M3_SPEC.md` §3.3, §6, §7.2).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::boot_auth::{validate_raw_sha256, validate_tx_id};
use crate::disk::validate_feature_guid;
use crate::durable::{
    BoundedFlock, open_confined_dir_under, read_confined_file_checked,
    read_confined_root_owned_file_under, validate_uuid, write_atomic_durable_under,
};
use crate::jcs::{reject_duplicate_json_keys, to_jcs_bytes};
use crate::seed::{
    SIGNATURE_ALG_ED25519, SeedSignature, TrustExpectation, sign_domain_payload,
    strip_digest_prefix, verify_domain_payload,
};

// Shared 5-level global lock order paths (M3_SPEC.md §7.2):
// 1. store.lock -> 2. stage.lock -> 3. esp.lock -> 4. /run/loam/tx/switch.lock -> 5. authorized.lock
pub const RUN_LOAM_ROOT: &str = "/run/loam";
pub const STORE_LOCK_FILE: &str = "store.lock";
pub const STAGE_LOCK_FILE: &str = "stage.lock";
pub const ESP_LOCK_FILE: &str = "esp.lock";
pub const SWITCH_TX_DIR: &str = "/run/loam/tx";
pub const SWITCH_LOCK_FILE: &str = "switch.lock";
pub const SWITCH_STATE_FILE: &str = "state.json";

pub const BOOT_SETTLED_FILE: &str = "boot-settled.json";
pub const GC_ROOTS_REL_DIR: &str = "gc-roots";
pub const BOOT_FAILED_REL_PATH: &str = "var/lib/loam/boot-failed.json";
pub const BOOT_PAYLOADS_REL_DIR: &str = "var/lib/loam/boot-payloads";
pub const DISK_LAYOUT_REL_PATH: &str = "var/lib/loam/disk-layout.json";
pub const DISK_REPLACE_INTENT_REL_PATH: &str = "var/lib/loam/disk-replace-intent.json";
pub const DISK_REPLACE_INTENT_SCHEMA: u32 = 1;

pub const BOOT_SETTLED_SCHEMA: u32 = 1;
pub const BOOT_FAILED_SCHEMA: u32 = 1;
pub const GC_ROOT_PIN_SCHEMA: u32 = 1;
pub const BOOT_INVENTORY_FORMAT: u32 = 1;
pub const HEALTH_PROBE_INVENTORY_FORMAT: u32 = 1;
pub const RESCUE_MANIFEST_FORMAT: u32 = 1;
pub const RESCUE_SIGNING_DOMAIN: &[u8] = b"loam/rescue/v1\0";
pub const BUNDLE_STORE_REL_DIR: &str = "store";

/// Acquires level-1 `/run/loam/store.lock` (`M3_SPEC.md` §7.2 global lock order).
pub fn acquire_store_lock(timeout: Duration) -> Result<BoundedFlock> {
    BoundedFlock::acquire_under(
        Path::new(RUN_LOAM_ROOT),
        Path::new(STORE_LOCK_FILE),
        timeout,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Acquires level-2 `/run/loam/stage.lock` (`M3_SPEC.md` §7.2 global lock order).
pub fn acquire_stage_lock(timeout: Duration) -> Result<BoundedFlock> {
    BoundedFlock::acquire_under(
        Path::new(RUN_LOAM_ROOT),
        Path::new(STAGE_LOCK_FILE),
        timeout,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Acquires level-3 `/run/loam/esp.lock` (`M3_SPEC.md` §7.2 global lock order).
pub fn acquire_esp_lock(timeout: Duration) -> Result<BoundedFlock> {
    BoundedFlock::acquire_under(Path::new(RUN_LOAM_ROOT), Path::new(ESP_LOCK_FILE), timeout)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Acquires the single shared `/run/loam/tx/switch.lock` used by both
/// `loam-switch` and `loam-boot` (`R2-6`).
pub fn acquire_shared_switch_lock(timeout: Duration) -> Result<BoundedFlock> {
    let _ = open_confined_dir_under(Path::new(RUN_LOAM_ROOT), Path::new("tx"), true, 0o700)
        .context("ensuring /run/loam/tx exists")?;
    BoundedFlock::acquire_under(
        Path::new(SWITCH_TX_DIR),
        Path::new(SWITCH_LOCK_FILE),
        timeout,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Publishes `/run/loam/gc-roots/<pin.id>.json` atomically (caller holds
/// `/run/loam/store.lock`, `M3_SPEC.md` §7.2).
pub fn write_gc_root_pin(run_loam_root: &Path, pin: &GcRootPin) -> Result<()> {
    pin.validate()?;
    let _ = open_confined_dir_under(run_loam_root, Path::new(GC_ROOTS_REL_DIR), true, 0o700)
        .context("ensuring gc-roots directory exists")?;
    let bytes = to_jcs_bytes(pin)?;
    let filename = format!("{}.json", pin.id);
    write_atomic_durable_under(
        &run_loam_root.join(GC_ROOTS_REL_DIR),
        Path::new(&filename),
        &bytes,
        0o644,
    )
}

/// Removes `/run/loam/gc-roots/<id>.json` if present.
pub fn remove_gc_root_pin(run_loam_root: &Path, id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 64
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "invalid gc-root pin id '{id}'"
    );
    let path = run_loam_root
        .join(GC_ROOTS_REL_DIR)
        .join(format!("{id}.json"));
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing gc-root pin {}", path.display())),
    }
}

/// Reads and verifies root-owned `/run/loam/boot-settled.json` against the
/// live promoted trial context (`M3_SPEC.md` §6.3).
pub fn read_verified_boot_settled(
    run_loam_root: &Path,
    live_kernel_boot_id: &str,
    expected_boot_id: &str,
    expected_seed_sha256: &str,
    expected_trial_id: &str,
) -> Result<BootSettledMarker> {
    let raw = read_confined_root_owned_file_under(run_loam_root, Path::new(BOOT_SETTLED_FILE))
        .context("reading /run/loam/boot-settled.json")?;
    reject_duplicate_json_keys(&raw)?;
    let marker: BootSettledMarker =
        serde_json::from_slice(&raw).context("parsing boot-settled.json")?;
    marker.validate()?;
    ensure!(
        marker.kernel_boot_id == live_kernel_boot_id
            && marker.boot_id == expected_boot_id
            && marker.seed_sha256 == expected_seed_sha256
            && marker.trial_id == expected_trial_id,
        "boot-settled.json mismatch (marker={marker:?})"
    );
    Ok(marker)
}

#[derive(Debug, Deserialize)]
struct TxStateProbe {
    kernel_boot_id: String,
    state: String,
}

/// Checks whether an active non-terminal `loam-switch` transaction exists for
/// `live_kernel_boot_id` inside `tx_dir` (caller holds `/run/loam/tx/switch.lock`).
pub fn is_live_switch_active(
    tx_dir: &Path,
    live_kernel_boot_id: &str,
    require_root_owned: bool,
) -> Result<bool> {
    let Some(raw) = read_confined_file_checked(
        tx_dir,
        Path::new(SWITCH_STATE_FILE),
        require_root_owned,
        true,
    )?
    else {
        return Ok(false);
    };
    reject_duplicate_json_keys(&raw)?;
    let probe: TxStateProbe =
        serde_json::from_slice(&raw).context("parsing /run/loam/tx/state.json")?;
    if probe.kernel_boot_id != live_kernel_boot_id {
        return Ok(false);
    }
    let terminal = matches!(
        probe.state.as_str(),
        "confirmed" | "previous_confirmed" | "aborted_pre_publish"
    );
    Ok(!terminal)
}

/// Published at `/run/loam/boot-settled.json` ONLY AFTER durable promotion of
/// a trial boot in `authorized.json` (`M3_SPEC.md` §6.3–§6.4, `S3`, `S17`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootSettledMarker {
    pub schema: u32,
    pub kernel_boot_id: String,
    pub boot_id: String,
    pub seed_sha256: String,
    pub trial_id: String,
    pub settled_revision: u64,
}

impl BootSettledMarker {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == BOOT_SETTLED_SCHEMA,
            "unsupported boot-settled schema {}",
            self.schema
        );
        validate_uuid(&self.kernel_boot_id)?;
        strip_digest_prefix(&self.boot_id, "sha256:")?;
        validate_raw_sha256(&self.seed_sha256, "boot_settled.seed_sha256")?;
        validate_tx_id(&self.trial_id)?;
        ensure!(self.settled_revision >= 1, "settled_revision must be >= 1");
        Ok(())
    }
}

/// Summarized crash log captured from `/var/lib/systemd/pstore/` on fallback boot.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PstoreSummary {
    pub files: Vec<String>,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootFailedEntry {
    pub trial_id: String,
    pub boot_id: String,
    pub seed_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_boot_id: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pstore: Option<PstoreSummary>,
}

/// Durable anti-loop failed-trial record at `/persist/var/lib/loam/boot-failed.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootFailedLog {
    pub schema: u32,
    pub entries: Vec<BootFailedEntry>,
}

impl Default for BootFailedLog {
    fn default() -> Self {
        Self {
            schema: BOOT_FAILED_SCHEMA,
            entries: Vec::new(),
        }
    }
}

impl BootFailedLog {
    /// Idempotently appends a failed trial entry deduplicated by `trial_id`.
    /// Returns `true` if newly recorded, `false` if already present.
    pub fn record_idempotent(&mut self, entry: BootFailedEntry) -> Result<bool> {
        ensure!(
            self.schema == BOOT_FAILED_SCHEMA,
            "unsupported boot-failed schema {}",
            self.schema
        );
        validate_tx_id(&entry.trial_id)?;
        strip_digest_prefix(&entry.boot_id, "sha256:")?;
        validate_raw_sha256(&entry.seed_sha256, "boot_failed.seed_sha256")?;
        if let Some(kb) = &entry.kernel_boot_id {
            validate_uuid(kb)?;
        }
        ensure!(
            !entry.reason.trim().is_empty(),
            "failure reason must not be empty"
        );
        if self.entries.iter().any(|e| e.trial_id == entry.trial_id) {
            return Ok(false);
        }
        self.entries.push(entry);
        Ok(true)
    }

    pub fn has_failed_boot_id(&self, boot_id: &str) -> bool {
        self.entries.iter().any(|e| e.boot_id == boot_id)
    }
}

/// Self-contained GC pin file at `/run/loam/gc-roots/<id>.json` (`M3_SPEC.md` §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GcRootPin {
    pub schema: u32,
    pub id: String,
    pub seed_sha256: String,
    /// Exact 64-hex fs-verity digests of `[base, apps, config]` EROFS images.
    pub erofs_digests: [String; 3],
}

impl GcRootPin {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == GC_ROOT_PIN_SCHEMA,
            "unsupported gc-root pin schema {}",
            self.schema
        );
        ensure!(
            !self.id.is_empty()
                && self.id.len() <= 64
                && self
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "invalid gc-root pin id '{}'",
            self.id
        );
        validate_raw_sha256(&self.seed_sha256, "gc_root_pin.seed_sha256")?;
        for d in &self.erofs_digests {
            validate_raw_sha256(d, "gc_root_pin.erofs_digest")?;
        }
        Ok(())
    }
}

/// Durable intent record written before destructive GPT partitioning during
/// `loam-boot disk-replace` so interrupted replacements after partitioning and
/// before ZFS attachment can safely resume (`S4`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiskReplaceIntent {
    pub schema: u32,
    pub pool_name: String,
    pub pool_guid: String,
    pub role: crate::disk::DiskRole,
    pub old_serial: String,
    pub new_serial: String,
}

impl DiskReplaceIntent {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == DISK_REPLACE_INTENT_SCHEMA,
            "unsupported disk-replace-intent schema {}",
            self.schema
        );
        ensure!(
            !self.pool_name.is_empty() && !self.pool_guid.is_empty(),
            "disk-replace-intent pool_name and pool_guid must not be empty"
        );
        ensure!(
            !self.old_serial.is_empty() && !self.new_serial.is_empty(),
            "disk-replace-intent serials must not be empty"
        );
        Ok(())
    }
}

/// Network reachability probe spec embedded in authenticated `/etc/loam/boot.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkProbeSpec {
    pub tcp_addr: String,
    pub timeout_ms: u64,
    pub require_non_loopback: bool,
}

impl NetworkProbeSpec {
    pub fn validate(&self) -> Result<()> {
        let addr: std::net::SocketAddr = self
            .tcp_addr
            .parse()
            .with_context(|| format!("invalid network_probe.tcp_addr '{}'", self.tcp_addr))?;
        ensure!(
            !self.require_non_loopback || !addr.ip().is_loopback(),
            "network_probe.tcp_addr '{}' cannot be loopback when require_non_loopback=true",
            self.tcp_addr
        );
        ensure!(
            (100..=60_000).contains(&self.timeout_ms),
            "network_probe.timeout_ms {} must be in 100..=60000",
            self.timeout_ms
        );
        Ok(())
    }
}

/// Authenticated `/etc/loam/boot.json` inventory synthesized by `loam`'s linker
/// and consumed by `loam-boot trial` (`BootBlocker` units) and `loam-boot settle`
/// (network reachability probe, `M3_SPEC.md` §2, §6.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootInventory {
    pub format: u32,
    pub runners: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_probe: Option<NetworkProbeSpec>,
}

impl BootInventory {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == BOOT_INVENTORY_FORMAT,
            "unsupported boot.json format {} (expected {BOOT_INVENTORY_FORMAT})",
            self.format
        );
        for unit in &self.runners {
            ensure!(
                !unit.trim().is_empty(),
                "boot.json runner unit name must not be empty"
            );
        }
        if let Some(probe) = &self.network_probe {
            probe.validate()?;
        }
        Ok(())
    }
}

/// Authenticated `/etc/loam/health.d/<name>.json` inventory synthesized by
/// `loam`'s linker and checked by `loam-boot settle` (`M3_SPEC.md` §6.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthProbeInventory {
    pub format: u32,
    pub name: String,
    pub unit: String,
    pub socket: String,
}

impl HealthProbeInventory {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == HEALTH_PROBE_INVENTORY_FORMAT,
            "unsupported health probe format {} (expected {HEALTH_PROBE_INVENTORY_FORMAT})",
            self.format
        );
        ensure!(
            !self.name.trim().is_empty()
                && !self.unit.trim().is_empty()
                && self.socket.starts_with('/'),
            "invalid health probe entry ({:?}, {:?}, {:?})",
            self.name,
            self.unit,
            self.socket
        );
        Ok(())
    }
}

/// Unsigned payload of detached `/loam/rescue/rescue-manifest.json` (`M3_SPEC.md` §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedRescueManifest {
    pub format: u32,
    pub host: String,
    pub target: String,
    pub rescue_epoch: u64,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub microcode_sha256: Option<String>,
    pub openzfs_version: String,
    pub supported_rw_features: BTreeMap<String, String>,
}

/// Detached Ed25519-signed independent rescue manifest (`loam/rescue/v1\0`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RescueManifest {
    pub format: u32,
    pub host: String,
    pub target: String,
    pub rescue_epoch: u64,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub microcode_sha256: Option<String>,
    pub openzfs_version: String,
    pub supported_rw_features: BTreeMap<String, String>,
    pub signature: SeedSignature,
}

impl UnsignedRescueManifest {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == RESCUE_MANIFEST_FORMAT,
            "unsupported rescue-manifest format {} (expected {RESCUE_MANIFEST_FORMAT})",
            self.format
        );
        ensure!(
            !self.host.is_empty() && !self.target.is_empty(),
            "rescue-manifest host and target must not be empty"
        );
        ensure!(self.rescue_epoch >= 1, "rescue_epoch must be >= 1");
        strip_digest_prefix(&self.kernel_sha256, "sha256:")
            .context("invalid rescue kernel_sha256")?;
        strip_digest_prefix(&self.initrd_sha256, "sha256:")
            .context("invalid rescue initrd_sha256")?;
        if let Some(uc) = &self.microcode_sha256 {
            strip_digest_prefix(uc, "sha256:").context("invalid rescue microcode_sha256")?;
        }
        ensure!(
            !self.openzfs_version.is_empty(),
            "rescue openzfs_version must not be empty"
        );
        ensure!(
            !self.supported_rw_features.is_empty(),
            "rescue supported_rw_features must not be empty"
        );
        for (name, guid) in &self.supported_rw_features {
            ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
                "invalid rescue feature name '{name}'"
            );
            validate_feature_guid(guid)?;
        }
        Ok(())
    }
}

/// Signs an `UnsignedRescueManifest` using RFC 8785 JCS and domain separator
/// `loam/rescue/v1\0`, returning canonical JCS signed JSON bytes.
pub fn sign_rescue_manifest(
    unsigned: &UnsignedRescueManifest,
    key_id: &str,
    secret_key_bytes: &[u8; 32],
) -> Result<Vec<u8>> {
    unsigned.validate()?;
    ensure!(!key_id.is_empty(), "key_id must not be empty");
    let unsigned_jcs = to_jcs_bytes(unsigned)?;
    let sig = sign_domain_payload(RESCUE_SIGNING_DOMAIN, &unsigned_jcs, secret_key_bytes);
    let signed = RescueManifest {
        format: unsigned.format,
        host: unsigned.host.clone(),
        target: unsigned.target.clone(),
        rescue_epoch: unsigned.rescue_epoch,
        kernel_sha256: unsigned.kernel_sha256.clone(),
        initrd_sha256: unsigned.initrd_sha256.clone(),
        microcode_sha256: unsigned.microcode_sha256.clone(),
        openzfs_version: unsigned.openzfs_version.clone(),
        supported_rw_features: unsigned.supported_rw_features.clone(),
        signature: SeedSignature {
            alg: SIGNATURE_ALG_ED25519.to_string(),
            key_id: key_id.to_string(),
            sig,
        },
    };
    to_jcs_bytes(&signed)
}

/// Authenticates detached `rescue-manifest.json` bytes: duplicate-key rejection,
/// canonical RFC 8785 JCS, Ed25519 signature over `loam/rescue/v1\0`,
/// independent `host`/`target` binding, and `rescue_epoch >= min_rescue_epoch`.
pub fn verify_rescue_manifest(
    bytes: &[u8],
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
    min_rescue_epoch: u64,
) -> Result<RescueManifest> {
    reject_duplicate_json_keys(bytes).context("E_RESCUE_SIGNATURE_INVALID: duplicate JSON key")?;
    let parsed: RescueManifest = serde_json::from_slice(bytes)
        .context("E_RESCUE_SIGNATURE_INVALID: decoding rescue-manifest.json")?;
    let canonical = to_jcs_bytes(&parsed)?;
    ensure!(
        bytes == canonical.as_slice(),
        "E_RESCUE_SIGNATURE_INVALID: rescue-manifest.json is not canonical RFC 8785 JCS"
    );
    ensure!(
        parsed.signature.alg == SIGNATURE_ALG_ED25519,
        "E_RESCUE_SIGNATURE_INVALID: unsupported signature alg '{}'",
        parsed.signature.alg
    );
    let unsigned = UnsignedRescueManifest {
        format: parsed.format,
        host: parsed.host.clone(),
        target: parsed.target.clone(),
        rescue_epoch: parsed.rescue_epoch,
        kernel_sha256: parsed.kernel_sha256.clone(),
        initrd_sha256: parsed.initrd_sha256.clone(),
        microcode_sha256: parsed.microcode_sha256.clone(),
        openzfs_version: parsed.openzfs_version.clone(),
        supported_rw_features: parsed.supported_rw_features.clone(),
    };
    unsigned.validate()?;
    let unsigned_jcs = to_jcs_bytes(&unsigned)?;
    verify_domain_payload(
        RESCUE_SIGNING_DOMAIN,
        &unsigned_jcs,
        &parsed.signature.sig,
        pubkey,
    )
    .context("E_RESCUE_SIGNATURE_INVALID")?;

    if parsed.host != expectation.host || parsed.target != expectation.target {
        bail!(
            "E_RESCUE_SIGNATURE_INVALID: rescue manifest host/target {}/{} != expected {}/{}",
            parsed.host,
            parsed.target,
            expectation.host,
            expectation.target
        );
    }
    ensure!(
        parsed.rescue_epoch >= min_rescue_epoch,
        "E_RESCUE_SIGNATURE_INVALID: rescue_epoch {} < min_rescue_epoch {min_rescue_epoch}",
        parsed.rescue_epoch
    );
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seed::{generate_ed25519_keypair, public_key_from_secret};

    fn sample_rescue_unsigned() -> UnsignedRescueManifest {
        UnsignedRescueManifest {
            format: RESCUE_MANIFEST_FORMAT,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            rescue_epoch: 2,
            kernel_sha256: format!("sha256:{}", "1".repeat(64)),
            initrd_sha256: format!("sha256:{}", "2".repeat(64)),
            microcode_sha256: None,
            openzfs_version: "2.4.5".into(),
            supported_rw_features: BTreeMap::from([(
                "zstd_compress".into(),
                "org.freebsd:zstd_compress".into(),
            )]),
        }
    }

    #[test]
    fn rescue_manifest_sign_verify_and_negative_rejections() {
        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let exp = TrustExpectation {
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
        };
        let bytes = sign_rescue_manifest(&sample_rescue_unsigned(), "k1", &sk).unwrap();
        let verified = verify_rescue_manifest(&bytes, &pk, &exp, 1).unwrap();
        assert_eq!(verified.rescue_epoch, 2);

        // Wrong host rejected.
        let wrong_exp = TrustExpectation {
            host: "other-host".into(),
            target: "x86_64-linux-gnu".into(),
        };
        assert!(verify_rescue_manifest(&bytes, &pk, &wrong_exp, 1).is_err());

        // Downgraded rescue_epoch rejected.
        assert!(verify_rescue_manifest(&bytes, &pk, &exp, 3).is_err());

        // Wrong key rejected.
        let (sk2, _) = generate_ed25519_keypair().unwrap();
        let pk2 = public_key_from_secret(&sk2);
        assert!(verify_rescue_manifest(&bytes, &pk2, &exp, 1).is_err());

        // Tampered feature map rejected.
        let tampered = String::from_utf8(bytes)
            .unwrap()
            .replace("zstd_compress", "lz4_compress");
        assert!(verify_rescue_manifest(tampered.as_bytes(), &pk, &exp, 1).is_err());
    }

    #[test]
    fn boot_failed_log_deduplicates_by_trial_id() {
        let mut log = BootFailedLog::default();
        let entry = BootFailedEntry {
            trial_id: "1".repeat(32),
            boot_id: format!("sha256:{}", "a".repeat(64)),
            seed_sha256: "b".repeat(64),
            kernel_boot_id: None,
            reason: "pre_init_panic".into(),
            pstore: None,
        };
        assert!(log.record_idempotent(entry.clone()).unwrap());
        assert!(!log.record_idempotent(entry).unwrap());
        assert_eq!(log.entries.len(), 1);
        assert!(log.has_failed_boot_id(&format!("sha256:{}", "a".repeat(64))));
    }

    #[test]
    fn gc_root_pin_requires_all_three_product_digests() {
        let valid = GcRootPin {
            schema: GC_ROOT_PIN_SCHEMA,
            id: "stage-1".into(),
            seed_sha256: "a".repeat(64),
            erofs_digests: ["1".repeat(64), "2".repeat(64), "3".repeat(64)],
        };
        valid.validate().unwrap();

        let truncated = serde_json::json!({
            "schema": GC_ROOT_PIN_SCHEMA,
            "id": "stage-1",
            "seed_sha256": "a".repeat(64),
            "erofs_digests": ["1".repeat(64)],
        });
        assert!(serde_json::from_value::<GcRootPin>(truncated).is_err());
    }
}
