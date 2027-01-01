use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use loam_core::app_ref::AppEntry;
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::{AgentPayload, AgentRequest, LockedPkgSpec};
use loam_core::seed::sha256_hex;
use loam_core::vendor_units::VendorUnitsBaseline;
use serde::Serialize;

use crate::appliance::{
    DEFAULT_RPC_TIMEOUT, HEAVY_BUILD_RPC_TIMEOUT, HostCounters, WarmAppliance,
    rendered_config_to_rpc_files, stage_warm_appliance_inputs,
};
use crate::builder::{EXPECTED_KERNEL_RELEASE, build_fhs_binary_counted, create_builder_overlay};
use crate::cache::{
    CachedAppsEntry, CachedBaseEntry, CachedConfigEntry, ProductCacheIndex, compute_apps_cache_key,
    compute_base_cache_key, compute_config_cache_key,
};
use crate::classify::BuildReason;
use crate::initrd::{pack_builder_assets, verify_fhs_elf};
use crate::ir::LinkedHost;
use crate::lock::{LockedPackage, LockedRepo, sha256_file};
use crate::render::RenderedConfig;
use crate::scratch::{
    confine_scratch_file, ensure_confined_dir, publish_new_scratch_file_no_replace,
    unlink_confined_scratch_file, write_new_scratch_file,
};
use crate::seed_lock::{SeedLock, VerifiedSeedCache, ZfsSourceLock};
use crate::tier3::{STORE_SIZE_BYTES, create_sparse_raw_disk};

#[derive(Debug, Clone, Serialize)]
pub struct ProductCacheKeys {
    pub base: String,
    pub apps: String,
    pub config: String,
}

#[derive(Debug, Clone)]
pub struct ResolvedProducts {
    pub base: CachedBaseEntry,
    pub apps: CachedAppsEntry,
    pub config: CachedConfigEntry,
    pub cache_keys: ProductCacheKeys,
    pub cache_reused: Vec<String>,
    pub cache_rebuilt: Vec<String>,
    pub cache_reasons: Vec<BuildReason>,
    pub base_ms: f64,
    pub apps_ms: f64,
    pub config_ms: f64,
}

/// Unified warm KVM session and verified product resolver shared by `loam build`,
/// Tier 2 baseline, `E2` (30-edit warm config benchmark), and `E3` (app-only
/// edit) so cache resolution and store verification have one production path (S3).
pub struct WarmProductSession {
    appliance: Option<WarmAppliance>,
    pub cache_index: ProductCacheIndex,
    pub cache_index_path: Option<PathBuf>,
    pub store_disk: PathBuf,
    pending_store_tmp: Option<PathBuf>,
    pub staged_workspace: PathBuf,
    pub loam_init: PathBuf,
    pub loam_agent: PathBuf,
    pub loam_agent_sha256: String,
    pub keyring_filename: String,
    staged_snapshot_date: String,
    staged_repos: Vec<LockedRepo>,
    staged_packages: Vec<LockedPackage>,
    staged_zfs_build_packages: Vec<LockedPackage>,
    staged_zfs: ZfsSourceLock,
    pub appliance_boot_ms: f64,
}

impl WarmProductSession {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        scratch_dir: &Path,
        tmpdir: &Path,
        run_dir: &Path,
        store_disk: PathBuf,
        cache_index_path: Option<PathBuf>,
        lock: &SeedLock,
        verified: &VerifiedSeedCache,
        vendor_baseline: &VendorUnitsBaseline,
        pk: &[u8; 32],
        host_counters: &mut HostCounters,
    ) -> Result<Self> {
        Self::start_with_out_dir(
            scratch_dir,
            tmpdir,
            run_dir,
            store_disk,
            cache_index_path,
            None,
            lock,
            verified,
            vendor_baseline,
            pk,
            host_counters,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_with_out_dir(
        scratch_dir: &Path,
        tmpdir: &Path,
        run_dir: &Path,
        store_disk: PathBuf,
        cache_index_path: Option<PathBuf>,
        out_dir: Option<&Path>,
        lock: &SeedLock,
        verified: &VerifiedSeedCache,
        vendor_baseline: &VendorUnitsBaseline,
        pk: &[u8; 32],
        host_counters: &mut HostCounters,
    ) -> Result<Self> {
        let built_loam_init = build_fhs_binary_counted(
            "loam-init",
            scratch_dir,
            tmpdir,
            Some(&mut host_counters.host_cargo_invocations),
        )?;
        let built_loam_agent = build_fhs_binary_counted(
            "loam-agent",
            scratch_dir,
            tmpdir,
            Some(&mut host_counters.host_cargo_invocations),
        )?;

        let cache_index = match &cache_index_path {
            Some(path) => ProductCacheIndex::load_verified_from_scratch(path, pk)?,
            None => ProductCacheIndex::default(),
        };

        let in_dir = run_dir.join("in");
        let (keyring_filename, _staged_specs) =
            stage_warm_appliance_inputs(lock, verified, vendor_baseline, &in_dir)?;
        let (loam_init, loam_agent) =
            stage_guest_overlay_binaries(&in_dir, &built_loam_init, &built_loam_agent)?;
        let loam_agent_sha256 = sha256_file(&loam_agent)?;

        let builder_assets = pack_builder_assets(
            &verified.arch,
            &loam_init,
            &loam_agent,
            &run_dir.join("boot-builder"),
        )?;
        let staged_workspace = in_dir.join("workspace");
        let overlay = create_builder_overlay(
            &verified.builder_image,
            &run_dir.join("builder-overlay.qcow2"),
            tmpdir,
        )?;

        let (active_store_disk, pending_store_tmp, newly_created_store) =
            prepare_active_store_disk(&store_disk)?;
        struct TempStoreGuard(Option<PathBuf>);
        impl Drop for TempStoreGuard {
            fn drop(&mut self) {
                if let Some(tmp) = self.0.take() {
                    let _ = unlink_confined_scratch_file(&tmp);
                }
            }
        }
        let mut temp_guard = TempStoreGuard(pending_store_tmp);

        let boot_start = Instant::now();
        let appliance = {
            let mut appliance = WarmAppliance::start_with_out_dir(
                &builder_assets,
                &overlay,
                &active_store_disk,
                &verified.cargo_home,
                &in_dir,
                out_dir,
                run_dir,
                tmpdir,
            )?;
            let (store_payload, _, _) = appliance.call_ok(
                &AgentRequest::InitOrOpenStore {
                    format_if_fresh: newly_created_store,
                },
                DEFAULT_RPC_TIMEOUT,
            )?;
            ensure!(
                matches!(
                    store_payload,
                    AgentPayload::StoreReady {
                        verity_verified: true,
                        ..
                    }
                ),
                "unexpected InitOrOpenStore payload: {store_payload:?}"
            );
            appliance
        };
        let pending_store_tmp = temp_guard.0.take();
        let appliance_boot_ms = boot_start.elapsed().as_secs_f64() * 1000.0;

        Ok(Self {
            appliance: Some(appliance),
            cache_index,
            cache_index_path,
            store_disk,
            pending_store_tmp,
            staged_workspace,
            loam_init,
            loam_agent,
            loam_agent_sha256,
            keyring_filename,
            staged_snapshot_date: lock.arch_archive.snapshot_date.clone(),
            staged_repos: lock.repos.clone(),
            staged_packages: lock.packages.clone(),
            staged_zfs_build_packages: lock.zfs_build_packages.clone(),
            staged_zfs: lock.zfs.clone(),
            appliance_boot_ms,
        })
    }

    pub fn appliance(&self) -> Result<&WarmAppliance> {
        self.appliance
            .as_ref()
            .context("warm appliance already shut down")
    }

    pub fn appliance_mut(&mut self) -> Result<&mut WarmAppliance> {
        self.appliance
            .as_mut()
            .context("warm appliance already shut down")
    }

    fn locked_pkgs_subset_for(
        &self,
        lock: &SeedLock,
    ) -> Result<(Vec<LockedPkgSpec>, Vec<LockedPkgSpec>)> {
        verify_and_select_locked_pkgs(
            &self.staged_snapshot_date,
            &self.staged_repos,
            &self.staged_packages,
            &self.staged_zfs_build_packages,
            &self.staged_zfs,
            lock,
        )
    }

    /// Cleanly syncs and unmounts the guest store, publishes a newly initialized
    /// store disk without replacing any existing store (`linkat`), and commits
    /// the Ed25519-signed cache index (R2-2, S1).
    pub fn quiesce_and_commit(mut self, sk: &[u8; 32]) -> Result<loam_core::rpc::AgentCounters> {
        let appliance = self
            .appliance
            .take()
            .context("warm appliance already shut down")?;
        let pending = self.pending_store_tmp.take();
        let guest_counters = match appliance.quiesce_and_shutdown() {
            Ok(c) => c,
            Err(err) => {
                if let Some(tmp) = &pending {
                    let _ = unlink_confined_scratch_file(tmp);
                }
                return Err(err);
            }
        };
        if let Some(tmp) = pending
            && let Err(err) = publish_new_scratch_file_no_replace(&tmp, &self.store_disk)
        {
            let _ = unlink_confined_scratch_file(&tmp);
            return Err(err);
        }
        if let Some(path) = &self.cache_index_path {
            self.cache_index.save_signed_to_scratch(path, sk)?;
        }
        Ok(guest_counters)
    }

    /// Resolves `base`, `apps`, and `config` through the authenticated cache +
    /// live fs-verity verification inside `/mnt/store/repo`, rebuilding only on
    /// genuine cache miss and hashing the exact staged workspace snapshot (S1-S3, S5).
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_products(
        &mut self,
        host_counters: &mut HostCounters,
        linked: &LinkedHost,
        rendered: &RenderedConfig,
        lock: &SeedLock,
        vendor_baseline: &VendorUnitsBaseline,
        probe_app: &str,
        app_entry: &AppEntry,
        source_overrides_raw: &BTreeMap<String, Vec<u8>>,
        source_overrides_b64: &BTreeMap<String, String>,
    ) -> Result<ResolvedProducts> {
        let mut cache_reused = Vec::new();
        let mut cache_rebuilt = Vec::new();
        let mut cache_reasons = Vec::new();

        let base_start = Instant::now();
        let base_key = compute_base_cache_key(
            linked,
            lock,
            vendor_baseline,
            &self.staged_workspace,
            &self.loam_agent_sha256,
        )?;
        let (locked_pkgs, locked_zfs_pkgs) = self.locked_pkgs_subset_for(lock)?;
        let appliance = self
            .appliance
            .as_mut()
            .context("warm appliance already shut down")?;
        let base = resolve_or_build_base(
            appliance,
            host_counters,
            &mut self.cache_index,
            &base_key,
            &linked.target,
            &self.keyring_filename,
            &lock.rustup_offline_fixture.toolchain,
            &locked_pkgs,
            &lock.zfs.version,
            &lock.zfs.tarball_filename,
            &locked_zfs_pkgs,
            &mut cache_reused,
            &mut cache_rebuilt,
            &mut cache_reasons,
        )?;
        let base_ms = base_start.elapsed().as_secs_f64() * 1000.0;

        let apps_start = Instant::now();
        let apps_key = compute_apps_cache_key(
            linked,
            lock,
            &base.base_abi_id,
            &self.staged_workspace,
            &self.loam_agent_sha256,
            source_overrides_raw,
        )?;
        let apps = resolve_or_build_apps(
            appliance,
            host_counters,
            &mut self.cache_index,
            &apps_key,
            &linked.target,
            &base,
            &lock.rustup_offline_fixture.toolchain,
            probe_app,
            &app_entry.binary,
            source_overrides_b64,
            &mut cache_reused,
            &mut cache_rebuilt,
            &mut cache_reasons,
        )?;
        let apps_ms = apps_start.elapsed().as_secs_f64() * 1000.0;

        let config_start = Instant::now();
        let config_key = compute_config_cache_key(rendered)?;
        let config = resolve_or_ingest_config(
            appliance,
            host_counters,
            &mut self.cache_index,
            &config_key,
            rendered,
            &mut cache_reused,
            &mut cache_rebuilt,
            &mut cache_reasons,
        )?;
        let config_ms = config_start.elapsed().as_secs_f64() * 1000.0;

        Ok(ResolvedProducts {
            base,
            apps,
            config,
            cache_keys: ProductCacheKeys {
                base: base_key,
                apps: apps_key,
                config: config_key,
            },
            cache_reused,
            cache_rebuilt,
            cache_reasons,
            base_ms,
            apps_ms,
            config_ms,
        })
    }
}

impl Drop for WarmProductSession {
    fn drop(&mut self) {
        // Ensure QEMU exits and releases the temp disk BEFORE unlinking it (R2-2).
        drop(self.appliance.take());
        if let Some(tmp) = self.pending_store_tmp.take() {
            let _ = unlink_confined_scratch_file(&tmp);
        }
    }
}

/// Prepares the active store disk: reuses an existing confined store with
/// `format_if_fresh=false`, or exclusively creates a temporary blank disk to
/// be published via no-replace `linkat` only after clean quiesce (S9, R2-2).
fn prepare_active_store_disk(store_disk: &Path) -> Result<(PathBuf, Option<PathBuf>, bool)> {
    if store_disk.exists() {
        let confined = confine_scratch_file(store_disk)?;
        return Ok((confined, None, false));
    }
    let confined_dst = confine_scratch_file(store_disk)?;
    let parent = confined_dst
        .parent()
        .context("store disk path missing parent")?;
    let tmp_name = format!(
        ".seed-store-init.{}.{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let tmp_disk = create_sparse_raw_disk(&parent.join(tmp_name), STORE_SIZE_BYTES)?;
    Ok((tmp_disk.clone(), Some(tmp_disk), true))
}

#[allow(clippy::too_many_arguments)]
fn resolve_or_build_base(
    appliance: &mut WarmAppliance,
    host_counters: &mut HostCounters,
    cache_index: &mut ProductCacheIndex,
    cache_key: &str,
    target: &str,
    keyring_filename: &str,
    rust_toolchain: &str,
    locked_pkgs: &[LockedPkgSpec],
    zfs_version: &str,
    zfs_tarball_filename: &str,
    zfs_build_pkgs: &[LockedPkgSpec],
    reused: &mut Vec<String>,
    rebuilt: &mut Vec<String>,
    reasons: &mut Vec<BuildReason>,
) -> Result<CachedBaseEntry> {
    if let Some(cached) = cache_index.bases.get(cache_key).cloned() {
        verify_host_base_abi(
            &cached.base_erofs_verity_digest,
            target,
            &cached.base_abi_id,
        )?;
        if check_verified_image_present(appliance, host_counters, &cached.base_erofs_verity_digest)?
        {
            reused.push("base".into());
            return Ok(cached);
        }
    }

    host_counters.rpc_build_base_calls += 1;
    let (payload, _, _) = appliance.call_ok(
        &AgentRequest::BuildBase {
            target: target.to_string(),
            expected_kernel_release: EXPECTED_KERNEL_RELEASE.to_string(),
            keyring_filename: keyring_filename.to_string(),
            rust_toolchain: rust_toolchain.to_string(),
            packages: locked_pkgs.to_vec(),
            zfs_version: zfs_version.to_string(),
            zfs_tarball_filename: zfs_tarball_filename.to_string(),
            zfs_build_packages: zfs_build_pkgs.to_vec(),
        },
        HEAVY_BUILD_RPC_TIMEOUT,
    )?;
    let AgentPayload::BaseBuilt {
        base_erofs_verity_digest,
        base_abi_id,
        finalize,
    } = payload
    else {
        bail!("unexpected BuildBase payload: {payload:?}");
    };
    verify_host_base_abi(&base_erofs_verity_digest, target, &base_abi_id)?;

    let entry = CachedBaseEntry {
        base_erofs_verity_digest,
        base_abi_id,
        finalize,
    };
    cache_index
        .bases
        .insert(cache_key.to_string(), entry.clone());
    rebuilt.push("base".into());
    reasons.push(BuildReason {
        product: "base".into(),
        field: "cache.base_key".into(),
        detail: format!("cache miss for base key {cache_key}; rebuilt from locked Arch closure"),
    });
    Ok(entry)
}

#[allow(clippy::too_many_arguments)]
fn resolve_or_build_apps(
    appliance: &mut WarmAppliance,
    host_counters: &mut HostCounters,
    cache_index: &mut ProductCacheIndex,
    cache_key: &str,
    target: &str,
    base: &CachedBaseEntry,
    rust_toolchain: &str,
    app_name: &str,
    app_entry_binary: &str,
    source_overrides_b64: &BTreeMap<String, String>,
    reused: &mut Vec<String>,
    rebuilt: &mut Vec<String>,
    reasons: &mut Vec<BuildReason>,
) -> Result<CachedAppsEntry> {
    if let Some(cached) = cache_index.apps.get(cache_key).cloned() {
        ensure!(
            cached.requires_base == base.base_abi_id,
            "cached apps entry requires_base '{}' != base_abi_id '{}'",
            cached.requires_base,
            base.base_abi_id
        );
        if check_verified_image_present(appliance, host_counters, &cached.apps_erofs_verity_digest)?
        {
            reused.push("apps".into());
            return Ok(cached);
        }
    }

    let app_binary_rel = app_entry_binary
        .strip_prefix(&format!("{app_name}/"))
        .context("app binary missing app_name prefix")?;
    let expected_overrides = source_overrides_b64.len();
    host_counters.rpc_build_apps_calls += 1;
    let (payload, _, _) = appliance.call_ok(
        &AgentRequest::BuildApps {
            target: target.to_string(),
            base_erofs_verity_digest: base.base_erofs_verity_digest.clone(),
            base_abi_id: base.base_abi_id.clone(),
            rust_toolchain: rust_toolchain.to_string(),
            app_name: app_name.to_string(),
            app_binary_rel: app_binary_rel.to_string(),
            source_overrides_b64: source_overrides_b64.clone(),
        },
        HEAVY_BUILD_RPC_TIMEOUT,
    )?;
    let AgentPayload::AppsBuilt {
        apps_erofs_verity_digest,
        requires_base,
        m1_probe_elf_interp,
        m1_probe_needed,
        m1_probe_verneed_count,
        source_overrides_applied,
    } = payload
    else {
        bail!("unexpected BuildApps payload: {payload:?}");
    };
    ensure!(
        source_overrides_applied == expected_overrides,
        "expected {expected_overrides} source overrides applied, got {source_overrides_applied}"
    );
    ensure!(
        requires_base == base.base_abi_id,
        "built apps requires_base '{requires_base}' != base_abi_id '{}'",
        base.base_abi_id
    );
    ensure!(
        m1_probe_elf_interp == "/lib64/ld-linux-x86-64.so.2" && m1_probe_verneed_count > 0,
        "built app binary failed FHS/VERNEED sanity"
    );

    let entry = CachedAppsEntry {
        apps_erofs_verity_digest,
        requires_base,
        m1_probe_elf_interp,
        m1_probe_needed,
        m1_probe_verneed_count,
    };
    cache_index
        .apps
        .insert(cache_key.to_string(), entry.clone());
    rebuilt.push("apps".into());
    reasons.push(BuildReason {
        product: "apps".into(),
        field: "cache.apps_key".into(),
        detail: format!("cache miss for apps key {cache_key}; compiled and ABI-checked app"),
    });
    Ok(entry)
}

#[allow(clippy::too_many_arguments)]
fn resolve_or_ingest_config(
    appliance: &mut WarmAppliance,
    host_counters: &mut HostCounters,
    cache_index: &mut ProductCacheIndex,
    cache_key: &str,
    rendered: &RenderedConfig,
    reused: &mut Vec<String>,
    rebuilt: &mut Vec<String>,
    reasons: &mut Vec<BuildReason>,
) -> Result<CachedConfigEntry> {
    if let Some(cached) = cache_index.configs.get(cache_key).cloned()
        && cached.config_erofs_verity_digest == rendered.config_erofs_verity_digest
        && check_verified_image_present(
            appliance,
            host_counters,
            &cached.config_erofs_verity_digest,
        )?
    {
        reused.push("config".into());
        return Ok(cached);
    }

    host_counters.rpc_ingest_config_calls += 1;
    let (payload, _, _) = appliance.call_ok(
        &AgentRequest::IngestConfig {
            files: rendered_config_to_rpc_files(rendered),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let AgentPayload::ConfigIngested {
        config_erofs_verity_digest,
        ..
    } = payload
    else {
        bail!("unexpected IngestConfig payload: {payload:?}");
    };
    ensure!(
        config_erofs_verity_digest == rendered.config_erofs_verity_digest,
        "guest config_erofs_verity_digest '{config_erofs_verity_digest}' != host-rendered '{}'",
        rendered.config_erofs_verity_digest
    );

    let entry = CachedConfigEntry {
        config_erofs_verity_digest,
    };
    cache_index
        .configs
        .insert(cache_key.to_string(), entry.clone());
    rebuilt.push("config".into());
    reasons.push(BuildReason {
        product: "config".into(),
        field: "cache.config_key".into(),
        detail: format!("cache miss for config key {cache_key}; ingested into verified store"),
    });
    Ok(entry)
}

pub(crate) fn check_verified_image_present(
    appliance: &mut WarmAppliance,
    host_counters: &mut HostCounters,
    digest: &str,
) -> Result<bool> {
    host_counters.rpc_has_image_calls += 1;
    let (payload, _, _) = appliance.call_ok(
        &AgentRequest::HasVerifiedImage {
            erofs_verity_digest: digest.to_string(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let AgentPayload::HasVerifiedImage { present, verified } = payload else {
        bail!("unexpected HasVerifiedImage payload: {payload:?}");
    };
    Ok(present && verified)
}

pub(crate) fn verify_host_base_abi(
    base_erofs_verity_digest: &str,
    target: &str,
    reported_abi_id: &str,
) -> Result<()> {
    let payload = to_jcs_bytes(&serde_json::json!({
        "base_erofs_verity_digest": base_erofs_verity_digest,
        "target": target,
    }))?;
    let expected = format!("sha256:{}", sha256_hex(&payload));
    ensure!(
        reported_abi_id == expected,
        "base_abi_id '{reported_abi_id}' != host-recomputed '{expected}'"
    );
    Ok(())
}

/// Verifies that every requested snapshot, repository, and package identity
/// (`arch`, `sha256`, `pgpsig_sha256`, `db_sha256`) matches the staged mirror
/// BEFORE projecting to `LockedPkgSpec` (`R2-8`).
fn verify_and_select_locked_pkgs(
    staged_snapshot_date: &str,
    staged_repos: &[LockedRepo],
    staged_packages: &[LockedPackage],
    staged_zfs_build_packages: &[LockedPackage],
    staged_zfs: &ZfsSourceLock,
    lock: &SeedLock,
) -> Result<(Vec<LockedPkgSpec>, Vec<LockedPkgSpec>)> {
    ensure!(
        lock.arch_archive.snapshot_date == staged_snapshot_date,
        "requested arch snapshot '{}' != staged snapshot '{staged_snapshot_date}'",
        lock.arch_archive.snapshot_date
    );
    ensure!(
        lock.zfs == *staged_zfs,
        "requested [zfs] pin ({}, sha256={}) does not match staged OpenZFS source",
        lock.zfs.version,
        lock.zfs.tarball_sha256
    );
    for repo in &lock.repos {
        ensure!(
            staged_repos.contains(repo),
            "requested locked repo '{}' (arch={}, db_sha256={}) does not match staged mirror",
            repo.name,
            repo.arch,
            repo.db_sha256
        );
    }
    let mut specs = Vec::with_capacity(lock.packages.len());
    for pkg in &lock.packages {
        ensure!(
            staged_packages.contains(pkg),
            "requested locked package '{}' ({}, arch={}, sha256={}, sig={}) does not match staged mirror",
            pkg.name,
            pkg.filename,
            pkg.arch,
            pkg.sha256,
            pkg.pgpsig_sha256
        );
        specs.push(LockedPkgSpec {
            repo: pkg.repo.clone(),
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            filename: pkg.filename.clone(),
        });
    }
    let mut zfs_specs = Vec::with_capacity(lock.zfs_build_packages.len());
    for pkg in &lock.zfs_build_packages {
        ensure!(
            staged_zfs_build_packages.contains(pkg) || staged_packages.contains(pkg),
            "requested locked zfs_build_package '{}' ({}, sha256={}) does not match staged mirror",
            pkg.name,
            pkg.filename,
            pkg.sha256
        );
        zfs_specs.push(LockedPkgSpec {
            repo: pkg.repo.clone(),
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            filename: pkg.filename.clone(),
        });
    }
    Ok((specs, zfs_specs))
}

fn stage_guest_overlay_binaries(
    in_dir: &Path,
    loam_init: &Path,
    loam_agent: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let dst_dir = ensure_confined_dir(&in_dir.join("guest-bins"))?;
    let mut staged = Vec::with_capacity(2);
    for (src, name) in [(loam_init, "loam-init"), (loam_agent, "loam-agent")] {
        let bytes = std::fs::read(src)
            .with_context(|| format!("reading {name} {} for closure packing", src.display()))?;
        verify_fhs_elf(&bytes).with_context(|| format!("verifying FHS ELF linkage for {name}"))?;
        let dst = write_new_scratch_file(&dst_dir.join(name), &bytes)?;
        std::fs::set_permissions(&dst, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        staged.push(dst);
    }
    let staged_agent = staged.pop().expect("two binaries staged");
    let staged_init = staged.pop().expect("two binaries staged");
    Ok((staged_init, staged_agent))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subset_selection_rejects_mismatched_arch_pkg_sha_sig_sha_or_repo_db() {
        let lock_path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/seed.lock");
        let (base_lock, _, _) = SeedLock::from_file(&lock_path).unwrap();

        // Valid subset (drop one package) succeeds.
        let mut valid_sub = base_lock.clone();
        valid_sub.packages.pop();
        let (specs, zfs_specs) = verify_and_select_locked_pkgs(
            &base_lock.arch_archive.snapshot_date,
            &base_lock.repos,
            &base_lock.packages,
            &base_lock.zfs_build_packages,
            &base_lock.zfs,
            &valid_sub,
        )
        .unwrap();
        assert_eq!(specs.len(), valid_sub.packages.len());
        assert_eq!(zfs_specs.len(), valid_sub.zfs_build_packages.len());

        // Changing arch while keeping filename/version identical is rejected.
        let mut bad_arch = base_lock.clone();
        bad_arch.packages[0].arch = "aarch64".into();
        assert!(
            verify_and_select_locked_pkgs(
                &base_lock.arch_archive.snapshot_date,
                &base_lock.repos,
                &base_lock.packages,
                &base_lock.zfs_build_packages,
                &base_lock.zfs,
                &bad_arch
            )
            .is_err()
        );

        // Changing package sha256 while keeping filename/version identical is rejected.
        let mut bad_sha = base_lock.clone();
        bad_sha.packages[0].sha256 = "0".repeat(64);
        assert!(
            verify_and_select_locked_pkgs(
                &base_lock.arch_archive.snapshot_date,
                &base_lock.repos,
                &base_lock.packages,
                &base_lock.zfs_build_packages,
                &base_lock.zfs,
                &bad_sha
            )
            .is_err()
        );

        // Changing pgpsig_sha256 while keeping filename/version identical is rejected.
        let mut bad_sig = base_lock.clone();
        bad_sig.packages[0].pgpsig_sha256 = "f".repeat(64);
        assert!(
            verify_and_select_locked_pkgs(
                &base_lock.arch_archive.snapshot_date,
                &base_lock.repos,
                &base_lock.packages,
                &base_lock.zfs_build_packages,
                &base_lock.zfs,
                &bad_sig
            )
            .is_err()
        );

        // Changing repo db_sha256 is rejected.
        let mut bad_repo = base_lock.clone();
        bad_repo.repos[0].db_sha256 = "1".repeat(64);
        assert!(
            verify_and_select_locked_pkgs(
                &base_lock.arch_archive.snapshot_date,
                &base_lock.repos,
                &base_lock.packages,
                &base_lock.zfs_build_packages,
                &base_lock.zfs,
                &bad_repo
            )
            .is_err()
        );

        // Changing zfs tarball_sha256 is rejected.
        let mut bad_zfs = base_lock.clone();
        bad_zfs.zfs.tarball_sha256 = "2".repeat(64);
        assert!(
            verify_and_select_locked_pkgs(
                &base_lock.arch_archive.snapshot_date,
                &base_lock.repos,
                &base_lock.packages,
                &base_lock.zfs_build_packages,
                &base_lock.zfs,
                &bad_zfs
            )
            .is_err()
        );
    }
}
