use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const RPC_PORT_NAME: &str = "org.loam.rpc.v1";
pub const RPC_PROTOCOL_VERSION: u32 = 1;
pub const MAX_RPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LockedPkgSpec {
    pub repo: String,
    pub name: String,
    pub version: String,
    pub filename: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFinalizeSummary {
    pub modules_dep_lines: usize,
    pub tier3_modules: Vec<String>,
    pub openzfs_version: String,
    pub zfs_features_count: usize,
    pub vendor_units_files: usize,
    pub vendor_units_symlinks: usize,
    pub vendor_units_edges: usize,
    pub vendor_generators_files: usize,
    pub vendor_system_conf_files: usize,
    pub vendor_system_preset_files: usize,
    pub ld_so_cache_bytes: u64,
    pub ld_so_cache_entries: usize,
    pub ca_bundle_bytes: u64,
    pub vendor_passwd_entries: usize,
    pub vendor_group_entries: usize,
    pub pam_files: usize,
    pub pam_tree_sha256: String,
}

/// Identifies a verified external (non-inlined, `> INLINE_CONTENT_MAX_V0`)
/// backing object inside one of the three products (`base`, `apps`, `config`)
/// along with its physical ext4 block offset for offline corruption tests (`E7`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProductExternalObjectAnchor {
    pub rel_path: String,
    pub obj_verity_digest: String,
    pub file_size: u64,
    pub prefix_hex: String,
    pub first_block: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCounters {
    pub pacman_invocations: u64,
    pub cargo_invocations: u64,
    pub base_ingest_invocations: u64,
    pub apps_ingest_invocations: u64,
    pub config_ingest_invocations: u64,
    pub tier2_verify_invocations: u64,
}

impl AgentCounters {
    pub fn delta_since(&self, earlier: &Self) -> Self {
        Self {
            pacman_invocations: self
                .pacman_invocations
                .saturating_sub(earlier.pacman_invocations),
            cargo_invocations: self
                .cargo_invocations
                .saturating_sub(earlier.cargo_invocations),
            base_ingest_invocations: self
                .base_ingest_invocations
                .saturating_sub(earlier.base_ingest_invocations),
            apps_ingest_invocations: self
                .apps_ingest_invocations
                .saturating_sub(earlier.apps_ingest_invocations),
            config_ingest_invocations: self
                .config_ingest_invocations
                .saturating_sub(earlier.config_ingest_invocations),
            tier2_verify_invocations: self
                .tier2_verify_invocations
                .saturating_sub(earlier.tier2_verify_invocations),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFilePayload {
    pub mode: u32,
    pub content_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentReady {
    pub ready: bool,
    pub protocol: u32,
    pub kernel_release: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentRequest {
    InitOrOpenStore {
        format_if_fresh: bool,
    },
    HasVerifiedImage {
        erofs_verity_digest: String,
    },
    BuildBase {
        target: String,
        expected_kernel_release: String,
        keyring_filename: String,
        rust_toolchain: String,
        packages: Vec<LockedPkgSpec>,
        zfs_version: String,
        zfs_tarball_filename: String,
        zfs_build_packages: Vec<LockedPkgSpec>,
    },
    BuildApps {
        target: String,
        base_erofs_verity_digest: String,
        base_abi_id: String,
        rust_toolchain: String,
        app_name: String,
        app_binary_rel: String,
        /// Optional relative-path overrides strictly beneath `crates/m1-probe-svc/src/`
        /// (value is base64-encoded UTF-8 Rust source), allowing E3 app-only edits
        /// without mutating host repo files or the immutable 9p workspace share.
        #[serde(default)]
        source_overrides_b64: BTreeMap<String, String>,
    },
    IngestConfig {
        files: BTreeMap<String, ConfigFilePayload>,
    },
    VerifyTier2 {
        seed_json_b64: String,
        expected_seed_sha256: String,
        pubkey_hex: String,
        expected_host: String,
        expected_target: String,
    },
    CheckAbiNegative {
        base_erofs_verity_digest: String,
    },
    CheckAppRefEscape {
        app_name: String,
        app_binary_rel: String,
    },
    FormatPersistDisk {
        size_mib: u32,
        /// Relative paths inside the `/persist` ext4 root -> base64 file bytes.
        files_b64: BTreeMap<String, String>,
    },
    /// Packs verified `base`-derived per-image CPIO closures (`production`,
    /// `rescue`, `installer`) plus `vmlinuz` and `zfs-features.json` into the
    /// mounted `/mnt/out` scratch export directory (`M3_SPEC.md` §5.3).
    PackBootClosures {
        base_erofs_verity_digest: String,
        expected_kernel_release: String,
        #[serde(default)]
        include_rescue_9p: bool,
    },
    /// Exercises the three build-time per-image closure negatives (`M3_SPEC.md`
    /// §5.3 & `M3-E1(a)`): missing ELF shared library, missing kernel module
    /// dependency in `modules.dep`, and missing GRUB platform dir / ZFS
    /// compatibility profile.
    CheckClosureNegatives {
        base_erofs_verity_digest: String,
        expected_kernel_release: String,
    },
    /// Phase A of two-disk disposable KVM install (`M3_SPEC.md` §4.4):
    /// partitions both serial-matched target disks, formats ESPs, creates
    /// mirrored `rpool` + core/extra datasets + `@blank`, formats `seed-store`,
    /// and returns `boot-identity.json`, `disk-layout.json`, and `zfs-features.json`.
    InstallTwoDiskPrepare {
        disk_config_json: String,
        base_erofs_verity_digest: String,
        expected_kernel_release: String,
        wipe: bool,
    },
    /// Phase C of two-disk disposable KVM install (`M3_SPEC.md` §4.4):
    /// verifies staged payloads from `/mnt/in/install-payloads/`, ingests the
    /// signed Seed's 3 products from verified source store into target
    /// `seed-store` (`require_verity` + `repo.sync()`), seeds `/persist`,
    /// installs hybrid BIOS+UEFI GRUB onto both ESPs, writes canonical
    /// `grub.cfg` + 1024-byte `grubenv`, syncs, unmounts, and exports `rpool`.
    InstallTwoDiskFinalize {
        boot_identity_json: String,
        disk_layout_json: String,
        seed_json_b64: String,
        seed_sha256: String,
        rescue_manifest_json_b64: String,
        vmlinuz_sha256: String,
        prod_initrd_sha256: String,
        rescue_initrd_sha256: String,
        machine_id: String,
    },
    /// Exports verified EROFS images and all referenced external backing
    /// objects from the verified warm store into a single POSIX tar file under
    /// `/mnt/out/<dest_tar_name>` (`images/<hex>`, `objects/<2>/<62>`) for
    /// offline `loam-boot stage` and `rescue-rebuild-store` bundles.
    ExportStoreBundle {
        erofs_verity_digests: Vec<String>,
        dest_tar_name: String,
    },
    QuiesceAndShutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentPayload {
    StoreReady {
        formatted: bool,
        verity_verified: bool,
    },
    HasVerifiedImage {
        present: bool,
        verified: bool,
    },
    BaseBuilt {
        base_erofs_verity_digest: String,
        base_abi_id: String,
        finalize: AgentFinalizeSummary,
    },
    AppsBuilt {
        apps_erofs_verity_digest: String,
        requires_base: String,
        m1_probe_elf_interp: String,
        m1_probe_needed: Vec<String>,
        m1_probe_verneed_count: usize,
        source_overrides_applied: usize,
    },
    ConfigIngested {
        config_erofs_verity_digest: String,
        file_count: usize,
    },
    Tier2Verified {
        seed_sha256: String,
        base_mount_ok: bool,
        apps_mount_ok: bool,
        config_mount_ok: bool,
        resolved_exec: String,
        probe_response_raw: String,
        probe_message: String,
        boot_json_runners: usize,
        health_probe_ok: bool,
    },
    AbiNegativeChecked {
        rejected: bool,
        detail: String,
    },
    AppRefEscapeChecked {
        rejected: bool,
        detail: String,
    },
    PersistDiskFormatted {
        ext4_zstd_b64: String,
        file_count: usize,
    },
    BootClosuresPacked {
        vmlinuz_sha256: String,
        production_closure_sha256: String,
        rescue_closure_sha256: String,
        installer_closure_sha256: String,
        zfs_features_json_b64: String,
        production_modules_count: usize,
        rescue_modules_count: usize,
        installer_modules_count: usize,
        elf_binaries_checked: usize,
    },
    ClosureNegativesChecked {
        missing_elf_lib_rejected: bool,
        missing_module_dep_rejected: bool,
        missing_data_asset_rejected: bool,
        details: Vec<String>,
    },
    InstallTwoDiskPrepared {
        boot_identity_json: String,
        disk_layout_json: String,
        zfs_features_json: String,
    },
    InstallTwoDiskFinalized {
        pool_name: String,
        pool_guid: String,
        store_backend: String,
        active_boot_id: String,
        esp_grub_cfg_sha256: String,
        esp_count: usize,
        bios_installed: bool,
        uefi_installed: bool,
    },
    StoreBundleExported {
        tar_sha256: String,
        images_exported: usize,
        objects_exported: usize,
    },
    Quiesced {
        unmounted: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub error_kind: Option<String>,
    pub delta_counters: AgentCounters,
    pub total_counters: AgentCounters,
    pub payload: Option<AgentPayload>,
}

pub fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(input)
        .context("decoding base64 RPC payload")
}

pub fn write_json_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec(value).context("serializing RPC JSON frame")?;
    ensure!(
        bytes.len() < MAX_RPC_FRAME_BYTES,
        "outgoing RPC frame {} bytes exceeds limit {}",
        bytes.len(),
        MAX_RPC_FRAME_BYTES
    );
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .context("writing RPC frame to transport")?;
    writer.flush().context("flushing RPC frame")?;
    Ok(())
}

/// Reads a single newline-delimited JSON frame strictly capped at
/// `MAX_RPC_FRAME_BYTES`. Returns `Ok(None)` on clean EOF.
pub fn read_bounded_json_line<R: BufRead, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().context("reading RPC frame")?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("unexpected EOF mid-RPC frame ({} bytes read)", buf.len());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            ensure!(
                buf.len() + pos <= MAX_RPC_FRAME_BYTES,
                "incoming RPC frame exceeds {} byte limit",
                MAX_RPC_FRAME_BYTES
            );
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            break;
        }
        let len = available.len();
        ensure!(
            buf.len() + len <= MAX_RPC_FRAME_BYTES,
            "incoming RPC frame exceeds {} byte limit",
            MAX_RPC_FRAME_BYTES
        );
        buf.extend_from_slice(available);
        reader.consume(len);
    }

    if buf.ends_with(b"\r") {
        buf.pop();
    }
    let parsed: T = serde_json::from_slice(&buf).context("decoding RPC JSON frame")?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rpc_frame_round_trip_and_size_bound() {
        let req = AgentRequest::HasVerifiedImage {
            erofs_verity_digest: format!("fsverity-sha256:{}", "a".repeat(64)),
        };
        let mut wire = Vec::new();
        write_json_line(&mut wire, &req).expect("write");

        let mut cursor = Cursor::new(wire);
        let decoded: AgentRequest = read_bounded_json_line(&mut cursor)
            .expect("read")
            .expect("some");
        assert_eq!(decoded, req);
        let eof: Option<AgentRequest> = read_bounded_json_line(&mut cursor).expect("eof");
        assert!(eof.is_none());

        let huge = vec![b'x'; MAX_RPC_FRAME_BYTES + 16];
        let mut huge_cursor = Cursor::new(huge);
        let err = read_bounded_json_line::<_, AgentRequest>(&mut huge_cursor)
            .expect_err("must reject oversized RPC frame");
        assert!(err.to_string().contains("exceeds"));
    }

    #[test]
    fn counters_delta_subtracts_cleanly() {
        let before = AgentCounters {
            pacman_invocations: 2,
            cargo_invocations: 1,
            base_ingest_invocations: 1,
            apps_ingest_invocations: 1,
            config_ingest_invocations: 1,
            tier2_verify_invocations: 1,
        };
        let after = AgentCounters {
            pacman_invocations: 2,
            cargo_invocations: 1,
            base_ingest_invocations: 1,
            apps_ingest_invocations: 1,
            config_ingest_invocations: 31,
            tier2_verify_invocations: 31,
        };
        let d = after.delta_since(&before);
        assert_eq!(d.pacman_invocations, 0);
        assert_eq!(d.cargo_invocations, 0);
        assert_eq!(d.config_ingest_invocations, 30);
        assert_eq!(d.tier2_verify_invocations, 30);
    }
}
