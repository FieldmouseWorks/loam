//! Host orchestration for two-disk ZFS mirror installation (`loam install`,
//! `M3_SPEC.md` §4.4) and non-destructive candidate building (`loam build
//! --boot-identity <boot-identity.json>`, `M3_SPEC.md` §4.2).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use loam_core::boot_auth::{compute_boot_id, validate_raw_sha256};
use loam_core::boot_trial::{
    BUNDLE_STORE_REL_DIR, RESCUE_MANIFEST_FORMAT, UnsignedRescueManifest, sign_rescue_manifest,
    verify_rescue_manifest,
};
use loam_core::cpio::{CpioBuilder, concat_cpio_archives};
use loam_core::disk::{BootIdentity, DiskConfig, DiskLayout};
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::{AgentPayload, AgentRequest, decode_base64, encode_base64};
use loam_core::seed::{TrustExpectation, sha256_hex, sign_seed, verify_seed};
use loam_core::zfs_compat::ZfsFeaturesManifest;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::appliance::{DEFAULT_RPC_TIMEOUT, HEAVY_BUILD_RPC_TIMEOUT, HostCounters, WarmAppliance};
use crate::build::{assemble_unsigned_seed, extract_probe_app_contract};
use crate::builder::{EXPECTED_KERNEL_RELEASE, create_unique_subdir};
use crate::cache::CACHE_INDEX_FILENAME;
use crate::initrd::verify_fhs_elf;
use crate::linker::compile_manifest_file;
use crate::render::render_config_with_base_inputs;
use crate::resolver::WarmProductSession;
use crate::scratch::{
    ConfinedTempFile, confine_scratch_file, confine_scratch_path, ensure_confined_dir,
    write_atomic_scratch_file_group, write_new_scratch_file,
};
use crate::seed_lock::SeedLock;
use crate::tier3::{
    KEY_ID, create_sparse_raw_disk, ensure_host_signing_key, validate_lock_satisfies_base_packages,
};

const INSTALL_RPC_TIMEOUT: Duration = Duration::from_secs(300);
pub const DEFAULT_M3_DISK_SIZE_MIB: u64 = 8192;

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub manifest_path: PathBuf,
    pub disk_config_path: PathBuf,
    pub lock_path: PathBuf,
    pub disk_a_path: PathBuf,
    pub disk_b_path: PathBuf,
    pub out_dir: PathBuf,
    pub scratch_dir: PathBuf,
    pub wipe: bool,
    pub disk_size_mib: u64,
    /// Strictly internal test-harness switch; CLI `loam install` ALWAYS sets
    /// this to `false` so production initrds never carry suite capabilities.
    pub enable_test_smoke_auto: bool,
    pub run_closure_negatives: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClosureNegativesReport {
    pub missing_elf_lib_rejected: bool,
    pub missing_module_dep_rejected: bool,
    pub missing_data_asset_rejected: bool,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub ok: bool,
    pub host: String,
    pub target: String,
    pub pool_name: String,
    pub pool_guid: String,
    pub store_backend: String,
    pub active_boot_id: String,
    pub seed_sha256: String,
    pub vmlinuz_sha256: String,
    pub prod_initrd_sha256: String,
    pub rescue_initrd_sha256: String,
    pub esp_grub_cfg_sha256: String,
    pub esp_count: usize,
    pub bios_installed: bool,
    pub uefi_installed: bool,
    pub production_modules_count: usize,
    pub rescue_modules_count: usize,
    pub installer_modules_count: usize,
    pub elf_binaries_checked: usize,
    pub disk_a_path: String,
    pub disk_b_path: String,
    pub boot_identity_path: String,
    pub disk_layout_path: String,
    pub seed_path: String,
    pub rescue_manifest_path: String,
    pub closure_negatives: Option<ClosureNegativesReport>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone)]
pub struct BootIdentityBuildOptions {
    pub manifest_path: PathBuf,
    pub boot_identity_path: PathBuf,
    pub lock_path: PathBuf,
    pub out_dir: PathBuf,
    pub scratch_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootIdentityBuildReport {
    pub ok: bool,
    pub host: String,
    pub target: String,
    pub boot_id: String,
    pub seed_sha256: String,
    pub vmlinuz_sha256: String,
    pub prod_initrd_sha256: String,
    pub rescue_initrd_sha256: String,
    pub out_dir: String,
    pub elapsed_ms: f64,
}

pub(crate) struct PackedClosureFiles {
    pub vmlinuz: Vec<u8>,
    pub vmlinuz_sha256: String,
    pub prod_closure_cpio: Vec<u8>,
    pub rescue_closure_cpio: Vec<u8>,
    pub installer_closure_cpio: Vec<u8>,
    pub zfs_features: ZfsFeaturesManifest,
    pub production_modules_count: usize,
    pub rescue_modules_count: usize,
    pub installer_modules_count: usize,
    pub elf_binaries_checked: usize,
}

pub fn load_disk_config_file(path: &Path) -> Result<DiskConfig> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading disk config {}", path.display()))?;
    let cfg: DiskConfig =
        toml::from_str(&raw).with_context(|| format!("parsing disk config {}", path.display()))?;
    cfg.validate()?;
    Ok(cfg)
}

pub(crate) struct WarmInstallBuildOutput {
    pub linked: crate::ir::LinkedHost,
    pub rendered: crate::render::RenderedConfig,
    pub lock_sha256: String,
    pub probe_app: String,
    pub app_entry: loam_core::app_ref::AppEntry,
    pub products: crate::resolver::ResolvedProducts,
    pub closures: PackedClosureFiles,
    pub closure_negatives: Option<ClosureNegativesReport>,
    pub loam_init_bytes: Vec<u8>,
    pub loam_agent_bytes: Vec<u8>,
    pub store_disk: PathBuf,
    pub sk: [u8; 32],
    pub pk: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_warm_build_and_pack_closures(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    tmpdir: &Path,
    run_dir: &Path,
    run_closure_negatives: bool,
    export_store_to: Option<&Path>,
    export_only_apps_and_config: bool,
) -> Result<WarmInstallBuildOutput> {
    let linked = compile_manifest_file(manifest_path)
        .map_err(|diags| anyhow::anyhow!("manifest compilation failed: {diags:?}"))?;
    let (lock, lock_sha256, lock_dir) = SeedLock::from_file(lock_path)?;
    validate_lock_satisfies_base_packages(&linked, &lock)?;
    let cache_dir = confine_scratch_path(&scratch_dir.join("cache"))?;
    let verified = lock.verify_cache(&cache_dir, &lock_dir)?;
    let vendor_baseline = linked.vendor_units_baseline.clone();
    let (sk, pk) = ensure_host_signing_key(scratch_dir)?;

    let warm_dir = ensure_confined_dir(&scratch_dir.join("warm-store"))?;
    let store_disk = warm_dir.join("seed-store.ext4");
    let cache_index_path = warm_dir.join(CACHE_INDEX_FILENAME);
    let pack_out_dir = ensure_confined_dir(&run_dir.join("packed-closures"))?;

    let mut host_counters = HostCounters::default();
    let mut sess = WarmProductSession::start_with_out_dir(
        scratch_dir,
        tmpdir,
        run_dir,
        store_disk.clone(),
        Some(cache_index_path),
        Some(&pack_out_dir),
        &lock,
        &verified,
        &vendor_baseline,
        &pk,
        &mut host_counters,
    )?;

    let rendered = render_config_with_base_inputs(&linked, &sess.staged_workspace, &lock)?;
    let (probe_app, app_entry, _) = extract_probe_app_contract(&linked, &rendered)?;
    let empty_raw = BTreeMap::new();
    let empty_b64 = BTreeMap::new();
    let products = sess.resolve_products(
        &mut host_counters,
        &linked,
        &rendered,
        &lock,
        &vendor_baseline,
        &probe_app,
        &app_entry,
        &empty_raw,
        &empty_b64,
    )?;

    let closure_negatives = if run_closure_negatives {
        Some(run_closure_negatives_rpc(
            sess.appliance_mut()?,
            &products.base.base_erofs_verity_digest,
        )?)
    } else {
        None
    };

    let closures = fetch_boot_closures(
        sess.appliance_mut()?,
        &products.base.base_erofs_verity_digest,
        &pack_out_dir,
    )?;
    if let Some(bundle_out) = export_store_to {
        let mut digests = vec![
            products.apps.apps_erofs_verity_digest.clone(),
            products.config.config_erofs_verity_digest.clone(),
        ];
        if !export_only_apps_and_config {
            digests.insert(0, products.base.base_erofs_verity_digest.clone());
        }
        export_and_unpack_store_bundle(sess.appliance_mut()?, &pack_out_dir, &digests, bundle_out)?;
    }
    let loam_init_bytes = read_verified_guest_bin(&sess.loam_init, "loam-init")?;
    let loam_agent_bytes = read_verified_guest_bin(&sess.loam_agent, "loam-agent")?;
    let _ = sess.quiesce_and_commit(&sk)?;

    Ok(WarmInstallBuildOutput {
        linked,
        rendered,
        lock_sha256,
        probe_app,
        app_entry,
        products,
        closures,
        closure_negatives,
        loam_init_bytes,
        loam_agent_bytes,
        store_disk,
        sk,
        pk,
    })
}

fn run_closure_negatives_rpc(
    appliance: &mut WarmAppliance,
    base_erofs_verity_digest: &str,
) -> Result<ClosureNegativesReport> {
    let (neg_payload, _, _) = appliance.call_ok(
        &AgentRequest::CheckClosureNegatives {
            base_erofs_verity_digest: base_erofs_verity_digest.to_string(),
            expected_kernel_release: EXPECTED_KERNEL_RELEASE.to_string(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let AgentPayload::ClosureNegativesChecked {
        missing_elf_lib_rejected,
        missing_module_dep_rejected,
        missing_data_asset_rejected,
        details,
    } = neg_payload
    else {
        bail!("unexpected CheckClosureNegatives payload: {neg_payload:?}");
    };
    ensure!(
        missing_elf_lib_rejected && missing_module_dep_rejected && missing_data_asset_rejected,
        "closure negatives failed: {details:?}"
    );
    Ok(ClosureNegativesReport {
        missing_elf_lib_rejected,
        missing_module_dep_rejected,
        missing_data_asset_rejected,
        details,
    })
}

struct SignedPhaseBPayloads {
    boot_identity_jcs: Vec<u8>,
    prod_initrd: Vec<u8>,
    prod_initrd_sha256: String,
    rescue_initrd: Vec<u8>,
    rescue_initrd_sha256: String,
    seed_bytes: Vec<u8>,
    seed_sha256: String,
    expected_boot_id: String,
    rescue_manifest_bytes: Vec<u8>,
}

fn build_signed_phase_b_payloads(
    warm: &WarmInstallBuildOutput,
    boot_identity: &BootIdentity,
    enable_test_smoke_auto: bool,
) -> Result<SignedPhaseBPayloads> {
    let boot_identity_jcs = to_jcs_bytes(boot_identity)?;
    let expectation = TrustExpectation {
        host: warm.linked.host_name.clone(),
        target: warm.linked.target.clone(),
    };
    let (prod_initrd, prod_initrd_sha256) = pack_final_initrd(
        &warm.closures.prod_closure_cpio,
        &warm.loam_init_bytes,
        &warm.pk,
        &expectation,
        &boot_identity_jcs,
        enable_test_smoke_auto,
        false,
    )?;
    let (rescue_initrd, rescue_initrd_sha256) = pack_final_initrd(
        &warm.closures.rescue_closure_cpio,
        &warm.loam_init_bytes,
        &warm.pk,
        &expectation,
        &boot_identity_jcs,
        enable_test_smoke_auto,
        true,
    )?;

    let unsigned_seed = assemble_unsigned_seed(
        &warm.linked,
        &warm.rendered,
        &warm.products.base,
        &warm.products.apps,
        &warm.products.config,
        &warm.closures.vmlinuz_sha256,
        &prod_initrd_sha256,
        &warm.lock_sha256,
        &warm.probe_app,
        warm.app_entry.clone(),
    );
    let (signed_seed, seed_bytes, seed_sha256) = sign_seed(unsigned_seed, &warm.sk, KEY_ID)?;
    verify_seed(&seed_bytes, &seed_sha256, &warm.pk, &expectation, None)
        .context("self-verifying newly signed Seed")?;
    let expected_boot_id = compute_boot_id(&signed_seed)?;

    let unsigned_rescue = UnsignedRescueManifest {
        format: RESCUE_MANIFEST_FORMAT,
        host: warm.linked.host_name.clone(),
        target: warm.linked.target.clone(),
        rescue_epoch: 1,
        kernel_sha256: format!("sha256:{}", warm.closures.vmlinuz_sha256),
        initrd_sha256: format!("sha256:{rescue_initrd_sha256}"),
        microcode_sha256: None,
        openzfs_version: warm.closures.zfs_features.openzfs_version.clone(),
        supported_rw_features: warm.closures.zfs_features.supported_rw_features.clone(),
    };
    let rescue_manifest_bytes = sign_rescue_manifest(&unsigned_rescue, KEY_ID, &warm.sk)?;
    verify_rescue_manifest(&rescue_manifest_bytes, &warm.pk, &expectation, 1)
        .context("self-verifying newly signed RescueManifest")?;

    Ok(SignedPhaseBPayloads {
        boot_identity_jcs,
        prod_initrd,
        prod_initrd_sha256,
        rescue_initrd,
        rescue_initrd_sha256,
        seed_bytes,
        seed_sha256,
        expected_boot_id,
        rescue_manifest_bytes,
    })
}

/// Executes the non-circular 3-phase two-disk ZFS mirror installer
/// (`M3_SPEC.md` §4.4):
/// - Warm product build + per-image base closure packing (`PackBootClosures`),
/// - Phase A (`InstallTwoDiskPrepare`): disposable KVM installer partitions
///   both disks, creates mirrored `rpool` + `@blank` + `seed-store`, and emits
///   `boot-identity.json` + `disk-layout.json`,
/// - Phase B (Host): packs production & rescue initrds embedding
///   `boot-identity.json` + trust anchor, signs `seed.json` and
///   `rescue-manifest.json`, stages payloads into uncached 9p share,
/// - Phase C (`InstallTwoDiskFinalize`): ingests verified 3 products into
///   target `seed-store` (`repo.sync()`), seeds `/persist`, installs hybrid
///   BIOS+UEFI GRUB onto both ESPs, writes canonical `grub.cfg` + `grubenv`,
///   and exports `rpool`.
pub fn run_loam_install(opts: &InstallOptions) -> Result<InstallReport> {
    let start = Instant::now();
    let scratch_dir = ensure_confined_dir(&opts.scratch_dir)?;
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;
    let out_dir = ensure_confined_dir(&opts.out_dir)?;
    let run_dir = create_unique_subdir(&scratch_dir, "install-runs")?;

    let disk_cfg = load_disk_config_file(&opts.disk_config_path)?;
    let warm = run_warm_build_and_pack_closures(
        &opts.manifest_path,
        &opts.lock_path,
        &scratch_dir,
        &tmpdir,
        &run_dir,
        opts.run_closure_negatives,
        None,
        false,
    )?;
    ensure!(
        disk_cfg.host == warm.linked.host_name && disk_cfg.target == warm.linked.target,
        "disk config host/target ({}/{}) != host manifest ({}/{})",
        disk_cfg.host,
        disk_cfg.target,
        warm.linked.host_name,
        warm.linked.target
    );

    let installer_initrd = pack_installer_initrd(
        &warm.closures.installer_closure_cpio,
        &warm.loam_init_bytes,
        &warm.loam_agent_bytes,
    )?;
    let vmlinuz_boot_path =
        write_new_scratch_file(&run_dir.join("vmlinuz"), &warm.closures.vmlinuz)?;
    let installer_initrd_path =
        write_new_scratch_file(&run_dir.join("installer-initrd.img"), &installer_initrd)?;

    let (disk_a, disk_b) = prepare_target_disks_pair(
        &opts.disk_a_path,
        &opts.disk_b_path,
        &disk_cfg,
        opts.disk_size_mib,
        opts.wipe,
    )?;

    let installer_in_dir = ensure_confined_dir(&run_dir.join("installer-in"))?;
    let installer_run_dir = ensure_confined_dir(&run_dir.join("installer-vm"))?;
    let mut installer = WarmAppliance::start_installer(
        &vmlinuz_boot_path,
        &installer_initrd_path,
        &warm.store_disk,
        &[
            (&disk_a, disk_cfg.disks[0].serial.as_str()),
            (&disk_b, disk_cfg.disks[1].serial.as_str()),
        ],
        &installer_in_dir,
        &installer_run_dir,
        &tmpdir,
    )?;

    let (boot_identity, disk_layout) = execute_phase_a_prepare(
        &mut installer,
        &disk_cfg,
        &warm.products.base.base_erofs_verity_digest,
        &warm.closures.zfs_features,
        opts.wipe,
    )?;

    let phase_b =
        build_signed_phase_b_payloads(&warm, &boot_identity, opts.enable_test_smoke_auto)?;
    let stage_dir = ensure_confined_dir(&installer_in_dir.join("install-payloads"))?;
    write_atomic_scratch_file_group(&[
        (&stage_dir.join("vmlinuz"), &warm.closures.vmlinuz),
        (&stage_dir.join("initrd"), &phase_b.prod_initrd),
        (&stage_dir.join("rescue-initrd"), &phase_b.rescue_initrd),
    ])?;

    let (fin_payload, _, _) = installer.call_ok(
        &AgentRequest::InstallTwoDiskFinalize {
            boot_identity_json: String::from_utf8(phase_b.boot_identity_jcs.clone())?,
            disk_layout_json: String::from_utf8(to_jcs_bytes(&disk_layout)?)?,
            seed_json_b64: encode_base64(&phase_b.seed_bytes),
            seed_sha256: phase_b.seed_sha256.clone(),
            rescue_manifest_json_b64: encode_base64(&phase_b.rescue_manifest_bytes),
            vmlinuz_sha256: warm.closures.vmlinuz_sha256.clone(),
            prod_initrd_sha256: phase_b.prod_initrd_sha256.clone(),
            rescue_initrd_sha256: phase_b.rescue_initrd_sha256.clone(),
            machine_id: warm.linked.machine_id.clone(),
        },
        INSTALL_RPC_TIMEOUT,
    )?;
    installer.quiesce_and_shutdown_installer()?;

    publish_install_report(
        &out_dir,
        &warm,
        &disk_layout,
        &phase_b,
        fin_payload,
        &disk_a,
        &disk_b,
        start,
    )
}

fn execute_phase_a_prepare(
    installer: &mut WarmAppliance,
    disk_cfg: &DiskConfig,
    base_erofs_verity_digest: &str,
    expected_features: &ZfsFeaturesManifest,
    wipe: bool,
) -> Result<(BootIdentity, DiskLayout)> {
    let (prep_payload, _, _) = installer.call_ok(
        &AgentRequest::InstallTwoDiskPrepare {
            disk_config_json: serde_json::to_string(disk_cfg)?,
            base_erofs_verity_digest: base_erofs_verity_digest.to_string(),
            expected_kernel_release: EXPECTED_KERNEL_RELEASE.to_string(),
            wipe,
        },
        INSTALL_RPC_TIMEOUT,
    )?;
    let AgentPayload::InstallTwoDiskPrepared {
        boot_identity_json,
        disk_layout_json,
        zfs_features_json,
    } = prep_payload
    else {
        bail!("unexpected InstallTwoDiskPrepare payload: {prep_payload:?}");
    };
    let boot_identity: BootIdentity =
        serde_json::from_str(&boot_identity_json).context("parsing prepared BootIdentity")?;
    boot_identity.validate()?;
    let disk_layout: DiskLayout =
        serde_json::from_str(&disk_layout_json).context("parsing prepared DiskLayout")?;
    disk_layout.validate()?;
    let zfs_features: ZfsFeaturesManifest =
        serde_json::from_str(&zfs_features_json).context("parsing installer zfs-features.json")?;
    zfs_features.validate()?;
    ensure!(
        zfs_features == *expected_features,
        "installer zfs-features.json diverged from packed base closure zfs-features.json"
    );
    Ok((boot_identity, disk_layout))
}

#[allow(clippy::too_many_arguments)]
fn publish_install_report(
    out_dir: &Path,
    warm: &WarmInstallBuildOutput,
    disk_layout: &DiskLayout,
    phase_b: &SignedPhaseBPayloads,
    fin_payload: AgentPayload,
    disk_a: &Path,
    disk_b: &Path,
    start: Instant,
) -> Result<InstallReport> {
    let AgentPayload::InstallTwoDiskFinalized {
        pool_name,
        pool_guid,
        store_backend,
        active_boot_id,
        esp_grub_cfg_sha256,
        esp_count,
        bios_installed,
        uefi_installed,
    } = fin_payload
    else {
        bail!("unexpected InstallTwoDiskFinalize payload: {fin_payload:?}");
    };
    ensure!(
        active_boot_id == phase_b.expected_boot_id,
        "installer active_boot_id '{active_boot_id}' != host-computed '{}'",
        phase_b.expected_boot_id
    );

    let boot_identity_path = out_dir.join("boot-identity.json");
    let disk_layout_path = out_dir.join("disk-layout.json");
    let seed_path = out_dir.join("seed.json");
    let rescue_manifest_path = out_dir.join("rescue-manifest.json");
    let report = InstallReport {
        ok: true,
        host: warm.linked.host_name.clone(),
        target: warm.linked.target.clone(),
        pool_name,
        pool_guid,
        store_backend,
        active_boot_id,
        seed_sha256: phase_b.seed_sha256.clone(),
        vmlinuz_sha256: warm.closures.vmlinuz_sha256.clone(),
        prod_initrd_sha256: phase_b.prod_initrd_sha256.clone(),
        rescue_initrd_sha256: phase_b.rescue_initrd_sha256.clone(),
        esp_grub_cfg_sha256,
        esp_count,
        bios_installed,
        uefi_installed,
        production_modules_count: warm.closures.production_modules_count,
        rescue_modules_count: warm.closures.rescue_modules_count,
        installer_modules_count: warm.closures.installer_modules_count,
        elf_binaries_checked: warm.closures.elf_binaries_checked,
        disk_a_path: disk_a.display().to_string(),
        disk_b_path: disk_b.display().to_string(),
        boot_identity_path: boot_identity_path.display().to_string(),
        disk_layout_path: disk_layout_path.display().to_string(),
        seed_path: seed_path.display().to_string(),
        rescue_manifest_path: rescue_manifest_path.display().to_string(),
        closure_negatives: warm.closure_negatives.clone(),
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    };

    write_atomic_scratch_file_group(&[
        (&boot_identity_path, &phase_b.boot_identity_jcs),
        (&disk_layout_path, &to_jcs_bytes(disk_layout)?),
        (&seed_path, &phase_b.seed_bytes),
        (&rescue_manifest_path, &phase_b.rescue_manifest_bytes),
        (&out_dir.join("pubkey.ed25519"), &warm.pk),
        (
            &out_dir.join("install-report.json"),
            &serde_json::to_vec_pretty(&report)?,
        ),
    ])?;
    Ok(report)
}

/// Non-destructive candidate build against a persisted `boot-identity.json`
/// (`loam build --boot-identity`, `M3_SPEC.md` §4.2). Never reads `disk.toml`
/// and never embeds test-suite capabilities.
pub fn run_build_with_boot_identity(
    opts: &BootIdentityBuildOptions,
) -> Result<BootIdentityBuildReport> {
    let start = Instant::now();
    let scratch_dir = ensure_confined_dir(&opts.scratch_dir)?;
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;
    let out_dir = ensure_confined_dir(&opts.out_dir)?;
    let run_dir = create_unique_subdir(&scratch_dir, "m3-build-runs")?;

    let id_raw = fs::read(&opts.boot_identity_path)
        .with_context(|| format!("reading {}", opts.boot_identity_path.display()))?;
    let boot_identity: BootIdentity =
        serde_json::from_slice(&id_raw).context("parsing boot-identity.json")?;
    boot_identity.validate()?;

    let warm = run_warm_build_and_pack_closures(
        &opts.manifest_path,
        &opts.lock_path,
        &scratch_dir,
        &tmpdir,
        &run_dir,
        false,
        Some(&out_dir),
        false,
    )?;
    ensure!(
        boot_identity.host == warm.linked.host_name && boot_identity.target == warm.linked.target,
        "boot-identity host/target ({}/{}) != host manifest ({}/{})",
        boot_identity.host,
        boot_identity.target,
        warm.linked.host_name,
        warm.linked.target
    );

    let phase_b = build_signed_phase_b_payloads(&warm, &boot_identity, false)?;
    let seeds_dir = ensure_confined_dir(&out_dir.join("seeds"))?;
    write_atomic_scratch_file_group(&[
        (&out_dir.join("vmlinuz"), &warm.closures.vmlinuz),
        (&out_dir.join("initrd"), &phase_b.prod_initrd),
        (&out_dir.join("rescue-initrd"), &phase_b.rescue_initrd),
        (&out_dir.join("seed.json"), &phase_b.seed_bytes),
        (
            &seeds_dir.join(format!("{}.json", phase_b.seed_sha256)),
            &phase_b.seed_bytes,
        ),
        (
            &out_dir.join("rescue-manifest.json"),
            &phase_b.rescue_manifest_bytes,
        ),
        (
            &out_dir.join("boot-identity.json"),
            &phase_b.boot_identity_jcs,
        ),
    ])?;

    Ok(BootIdentityBuildReport {
        ok: true,
        host: warm.linked.host_name,
        target: warm.linked.target,
        boot_id: phase_b.expected_boot_id,
        seed_sha256: phase_b.seed_sha256,
        vmlinuz_sha256: warm.closures.vmlinuz_sha256,
        prod_initrd_sha256: phase_b.prod_initrd_sha256,
        rescue_initrd_sha256: phase_b.rescue_initrd_sha256,
        out_dir: out_dir.display().to_string(),
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    })
}

pub(crate) fn export_and_unpack_store_bundle(
    appliance: &mut WarmAppliance,
    pack_out_dir: &Path,
    erofs_verity_digests: &[String],
    bundle_out_dir: &Path,
) -> Result<(usize, usize)> {
    let tar_name = "store-bundle.tar";
    let (payload, _, _) = appliance.call_ok(
        &AgentRequest::ExportStoreBundle {
            erofs_verity_digests: erofs_verity_digests.to_vec(),
            dest_tar_name: tar_name.to_string(),
        },
        HEAVY_BUILD_RPC_TIMEOUT,
    )?;
    let AgentPayload::StoreBundleExported {
        tar_sha256,
        images_exported,
        objects_exported,
    } = payload
    else {
        bail!("unexpected ExportStoreBundle payload: {payload:?}");
    };

    let tar_path = confine_scratch_file(&pack_out_dir.join(tar_name))?;
    let mut hasher = Sha256::new();
    let mut f = File::open(&tar_path)?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    ensure!(
        actual == tar_sha256,
        "exported store-bundle.tar sha256 mismatch: got {actual}, expected {tar_sha256}"
    );

    let store_dst = ensure_confined_dir(&bundle_out_dir.join(BUNDLE_STORE_REL_DIR))?;
    extract_verified_store_tar_confined(&tar_path, &store_dst)?;
    let _ = fs::remove_file(&tar_path);
    Ok((images_exported, objects_exported))
}

/// Extracts `store-bundle.tar` into `store_dst` via descriptor-confined
/// `O_DIRECTORY | O_NOFOLLOW` parents (`ConfinedTempFile`) and atomic
/// `renameat`, rejecting symlinks below `store/` and overwriting truncated
/// pre-existing files (`S1`).
fn extract_verified_store_tar_confined(tar_path: &Path, store_dst: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(File::open(tar_path)?);
    let mut seq = 0u64;
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        ensure!(
            entry.header().entry_type().is_file(),
            "store-bundle.tar contains non-regular entry"
        );
        let rel = entry.path()?.into_owned();
        let (parent_dir, leaf_name) = validate_store_tar_entry_path(store_dst, &rel)?;
        seq = seq.saturating_add(1);
        let tmp_name = format!(".{leaf_name}.tmp.{}.{seq}", std::process::id());
        let (tmp, mut out) = ConfinedTempFile::create(&parent_dir, tmp_name)?;
        let copy_res = std::io::copy(&mut entry, &mut out).and_then(|_| out.sync_all());
        drop(out);
        if let Err(e) = copy_res {
            tmp.cleanup();
            return Err(e).with_context(|| format!("extracting store entry '{}'", rel.display()));
        }
        tmp.commit_as(std::ffi::OsStr::new(&leaf_name))
            .with_context(|| format!("atomically committing store entry '{}'", rel.display()))?;
    }
    Ok(())
}

fn validate_store_tar_entry_path(store_dst: &Path, rel: &Path) -> Result<(PathBuf, String)> {
    let mut comps = Vec::new();
    for c in rel.components() {
        match c {
            std::path::Component::Normal(s) => {
                comps.push(
                    s.to_str()
                        .with_context(|| format!("non-UTF8 tar path '{}'", rel.display()))?,
                );
            }
            _ => bail!("invalid store-bundle.tar entry path '{}'", rel.display()),
        }
    }
    match comps.as_slice() {
        ["images", hex] => {
            validate_raw_sha256(hex, "store-bundle.tar image digest")?;
            Ok((store_dst.join("images"), (*hex).to_string()))
        }
        ["objects", prefix, rest] => {
            ensure!(
                prefix.len() == 2 && rest.len() == 62,
                "invalid store-bundle.tar object path '{}'",
                rel.display()
            );
            validate_raw_sha256(&format!("{prefix}{rest}"), "store-bundle.tar object digest")?;
            Ok((store_dst.join("objects").join(prefix), (*rest).to_string()))
        }
        _ => bail!(
            "unexpected store-bundle.tar entry path '{}' (expected images/<64-hex> or objects/<2>/<62>)",
            rel.display()
        ),
    }
}

pub(crate) fn fetch_boot_closures(
    appliance: &mut WarmAppliance,
    base_erofs_verity_digest: &str,
    pack_out_dir: &Path,
) -> Result<PackedClosureFiles> {
    let (payload, _, _) = appliance.call_ok(
        &AgentRequest::PackBootClosures {
            base_erofs_verity_digest: base_erofs_verity_digest.to_string(),
            expected_kernel_release: EXPECTED_KERNEL_RELEASE.to_string(),
            include_rescue_9p: false,
        },
        HEAVY_BUILD_RPC_TIMEOUT,
    )?;
    let AgentPayload::BootClosuresPacked {
        vmlinuz_sha256,
        production_closure_sha256,
        rescue_closure_sha256,
        installer_closure_sha256,
        zfs_features_json_b64,
        production_modules_count,
        rescue_modules_count,
        installer_modules_count,
        elf_binaries_checked,
    } = payload
    else {
        bail!("unexpected PackBootClosures payload: {payload:?}");
    };

    let vmlinuz = read_verified_scratch_bytes(&pack_out_dir.join("vmlinuz"), &vmlinuz_sha256)?;
    let prod_closure_cpio = read_verified_scratch_bytes(
        &pack_out_dir.join("production-closure.cpio"),
        &production_closure_sha256,
    )?;
    let rescue_closure_cpio = read_verified_scratch_bytes(
        &pack_out_dir.join("rescue-closure.cpio"),
        &rescue_closure_sha256,
    )?;
    let installer_closure_cpio = read_verified_scratch_bytes(
        &pack_out_dir.join("installer-closure.cpio"),
        &installer_closure_sha256,
    )?;
    let feat_bytes = decode_base64(&zfs_features_json_b64)?;
    let zfs_features: ZfsFeaturesManifest =
        serde_json::from_slice(&feat_bytes).context("parsing zfs-features.json from closure")?;
    zfs_features.validate()?;

    Ok(PackedClosureFiles {
        vmlinuz,
        vmlinuz_sha256,
        prod_closure_cpio,
        rescue_closure_cpio,
        installer_closure_cpio,
        zfs_features,
        production_modules_count,
        rescue_modules_count,
        installer_modules_count,
        elf_binaries_checked,
    })
}

fn read_verified_scratch_bytes(path: &Path, expected_sha: &str) -> Result<Vec<u8>> {
    let confined = confine_scratch_file(path)?;
    let bytes = fs::read(&confined).with_context(|| format!("reading {}", confined.display()))?;
    let actual = sha256_hex(&bytes);
    ensure!(
        actual == expected_sha,
        "exported {} sha256 mismatch: got {actual}, expected {expected_sha}",
        confined.display()
    );
    Ok(bytes)
}

fn read_verified_guest_bin(path: &Path, label: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("reading {label} {}", path.display()))?;
    verify_fhs_elf(&bytes).with_context(|| format!("verifying FHS ELF linkage for {label}"))?;
    Ok(bytes)
}

fn pack_installer_initrd(
    installer_closure_cpio: &[u8],
    loam_init_bytes: &[u8],
    loam_agent_bytes: &[u8],
) -> Result<Vec<u8>> {
    let mut overlay = CpioBuilder::default();
    overlay.add_file("init", 0o755, loam_init_bytes.to_vec())?;
    overlay.add_file("usr/bin/loam-agent", 0o755, loam_agent_bytes.to_vec())?;
    let merged = concat_cpio_archives(&[installer_closure_cpio, &overlay.build()]);
    zstd::stream::encode_all(merged.as_slice(), 3).context("zstd-compressing installer initrd")
}

pub(crate) fn pack_final_initrd(
    base_closure_cpio: &[u8],
    loam_init_bytes: &[u8],
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
    boot_identity_jcs: &[u8],
    enable_test_smoke_auto: bool,
    is_rescue: bool,
) -> Result<(Vec<u8>, String)> {
    let mut overlay = CpioBuilder::default();
    overlay.add_file("init", 0o755, loam_init_bytes.to_vec())?;
    overlay.add_file("etc/loam/trust/pubkey.ed25519", 0o444, pubkey.to_vec())?;
    overlay.add_file(
        "etc/loam/trust/expect.json",
        0o444,
        to_jcs_bytes(expectation)?,
    )?;
    overlay.add_file(
        "etc/loam/trust/boot-identity.json",
        0o444,
        boot_identity_jcs.to_vec(),
    )?;
    if enable_test_smoke_auto {
        overlay.add_file(
            "etc/loam/m2/fault-suite-enabled",
            0o444,
            b"m2-fault-suite-enabled\n".to_vec(),
        )?;
        if is_rescue {
            overlay.add_file(
                "etc/loam/m3/rescue-smoke-auto-enable",
                0o444,
                b"m3-rescue-smoke-auto-enable\n".to_vec(),
            )?;
        } else {
            overlay.add_file(
                "etc/loam/m3/smoke-auto-enable",
                0o444,
                b"m3-smoke-auto-enable\n".to_vec(),
            )?;
        }
    }

    let merged = concat_cpio_archives(&[base_closure_cpio, &overlay.build()]);
    let compressed =
        zstd::stream::encode_all(merged.as_slice(), 3).context("zstd-compressing final initrd")?;
    let digest = sha256_hex(&compressed);
    Ok((compressed, digest))
}

fn prepare_target_disks_pair(
    disk_a_path: &Path,
    disk_b_path: &Path,
    disk_cfg: &DiskConfig,
    disk_size_mib: u64,
    wipe: bool,
) -> Result<(PathBuf, PathBuf)> {
    let min_disk_mib = disk_cfg
        .disks
        .iter()
        .map(|d| u64::from(d.bios_boot_mib) + u64::from(d.esp_mib))
        .max()
        .unwrap_or(513)
        + disk_cfg.store.size_mib
        + 1024;
    ensure!(
        disk_size_mib >= min_disk_mib,
        "target disk size {disk_size_mib} MiB is too small for layout (minimum {min_disk_mib} MiB for bios+esp+store+rpool headroom)"
    );
    let disk_size_bytes = disk_size_mib * 1024 * 1024;
    let disk_a = prepare_target_disk(disk_a_path, disk_size_bytes, wipe)?;
    let disk_b = prepare_target_disk(disk_b_path, disk_size_bytes, wipe)?;
    Ok((disk_a, disk_b))
}

fn prepare_target_disk(path: &Path, size_bytes: u64, wipe: bool) -> Result<PathBuf> {
    let confined = confine_scratch_file(path)?;
    if confined.exists() {
        ensure!(
            wipe,
            "target disk {} already exists; pass --wipe to overwrite",
            confined.display()
        );
        fs::remove_file(&confined)
            .with_context(|| format!("removing existing target disk {}", confined.display()))?;
    }
    create_sparse_raw_disk(&confined, size_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn store_tar_extraction_rejects_symlinks_and_overwrites_truncated_objects() {
        let scratch = Path::new(crate::scratch::MANDATED_SCRATCH_ROOT);
        if !scratch.is_dir() {
            return;
        }
        let dir = ensure_confined_dir(
            &scratch
                .join("tmp")
                .join(format!("s1-store-extract-{}", std::process::id())),
        )
        .unwrap();
        let _ = fs::remove_dir_all(&dir);
        let dir = ensure_confined_dir(&dir).unwrap();

        let obj_hex = "ab".repeat(32);
        let payload = b"full-verified-object-payload-bytes";
        let tar_path = dir.join("store-bundle.tar");
        {
            let mut builder = tar::Builder::new(File::create(&tar_path).unwrap());
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(
                    &mut header,
                    format!("objects/{}/{}", &obj_hex[..2], &obj_hex[2..]),
                    &payload[..],
                )
                .unwrap();
            builder.finish().unwrap();
        }

        // 1. Pre-existing truncated object MUST be overwritten atomically.
        let store1 = ensure_confined_dir(&dir.join("store-retry")).unwrap();
        let obj_dir = ensure_confined_dir(&store1.join("objects").join(&obj_hex[..2])).unwrap();
        let obj_file = obj_dir.join(&obj_hex[2..]);
        fs::write(&obj_file, b"trunc").unwrap();
        extract_verified_store_tar_confined(&tar_path, &store1).unwrap();
        assert_eq!(fs::read(&obj_file).unwrap(), payload);

        // 2. Pre-existing symlink under store/ MUST be rejected without escaping.
        let store2 = ensure_confined_dir(&dir.join("store-symlink")).unwrap();
        let escape_target = ensure_confined_dir(&dir.join("escape-target")).unwrap();
        symlink(&escape_target, store2.join("objects")).unwrap();
        assert!(extract_verified_store_tar_confined(&tar_path, &store2).is_err());
        assert!(fs::read_dir(&escape_target).unwrap().next().is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
