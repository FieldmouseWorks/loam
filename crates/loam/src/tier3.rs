use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use loam_core::app_ref::{AppEntry, AppRef};
use loam_core::jcs::to_jcs_bytes;
use loam_core::seed::{
    AppsProduct, AuthPolicy, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence,
    SeedProducts, StateProduct, TrustExpectation, UnsignedSeedManifest, generate_ed25519_keypair,
    public_key_from_secret, sha256_hex, sign_seed,
};
use loam_core::systemd::{
    validate_finite_stop_timeout, validate_runtime_socket, validate_service_message,
};
use loam_core::vendor_units::VendorUnitsBaseline;
use serde::{Deserialize, Serialize};

use crate::builder::{
    EXPECTED_KERNEL_RELEASE, build_fhs_binary, create_builder_overlay, create_unique_subdir,
    run_builder_kvm_json, run_qemu_and_parse_json,
};
use crate::initrd::{
    PackedSingleInitrd, build_manifest_erofs_disk, pack_builder_assets, pack_tier3_assets,
};
use crate::lock::verify_file_sha256;
use crate::schema::HostManifest;
use crate::scratch::{
    confine_scratch_file, confine_scratch_path, create_exclusive_scratch_file, ensure_confined_dir,
    hardlink_to_new_scratch_file, open_readonly_scratch_file, read_confined_fixture_file,
    write_new_scratch_file,
};
use crate::seed_lock::{SeedLock, VerifiedSeedCache};
use crate::tier3_probe::{
    TIER3_PROBE_SCRIPT, Tier3HappyReport, Tier3InitRejectionReport, evaluate_happy_tier3,
    evaluate_tier3_rejection,
};

const STORE_SIZE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const TIER3_HAPPY_TIMEOUT: Duration = Duration::from_secs(180);
const TIER3_NEG_TIMEOUT: Duration = Duration::from_secs(60);
const KEY_ID: &str = "m1-workspace-key-1";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BuilderFinalizeSummary {
    pub modules_dep_lines: usize,
    pub tier3_modules: Vec<String>,
    pub vendor_units_files: usize,
    pub vendor_units_symlinks: usize,
    pub vendor_units_edges: usize,
    pub ld_so_cache_bytes: u64,
    pub ld_so_cache_entries: usize,
    pub ca_bundle_bytes: u64,
    pub vendor_passwd_entries: usize,
    pub vendor_group_entries: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BuildStep2Report {
    pub ok: bool,
    pub base_erofs_verity_digest: String,
    pub base_abi_id: String,
    pub apps_erofs_verity_digest: String,
    pub config_erofs_verity_digest: String,
    pub m1_probe_elf_interp: String,
    pub m1_probe_needed: Vec<String>,
    pub m1_probe_verneed_count: usize,
    pub finalize: BuilderFinalizeSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tier3CaseOutcome {
    pub name: String,
    pub passed: bool,
    pub expectation: String,
    pub failed_phase: Option<String>,
    pub error_kind: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tier3SuiteReport {
    pub ok: bool,
    pub work_dir: String,
    pub seed_sha256: String,
    pub vmlinuz_sha256: String,
    pub tier3_initrd_sha256: String,
    pub base_erofs_verity_digest: String,
    pub base_abi_id: String,
    pub apps_erofs_verity_digest: String,
    pub config_erofs_verity_digest: String,
    pub pgp_verified_packages: usize,
    pub happy_report: Tier3HappyReport,
    pub cases: Vec<Tier3CaseOutcome>,
}

struct BuiltStep2Seed {
    run_dir: PathBuf,
    store_disk: PathBuf,
    tier3_assets: PackedSingleInitrd,
    built: BuildStep2Report,
    unsigned: UnsignedSeedManifest,
    signed_bytes: Vec<u8>,
    seed_sha256: String,
    sk: [u8; 32],
    rustup_dir: PathBuf,
    pgp_verified_packages: usize,
}

pub fn run_tier3_boot_suite(
    manifest_path: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
) -> Result<Tier3SuiteReport> {
    let scratch_dir = ensure_confined_dir(scratch_dir)?;
    let manifest = HostManifest::from_file(manifest_path)
        .map_err(|e| anyhow::anyhow!("loading host manifest: {e}"))?;
    let diags = manifest.validate_basic();
    ensure!(diags.is_empty(), "host manifest invalid: {diags:?}");

    let app_service = manifest
        .modules
        .app_service
        .as_ref()
        .context("host manifest missing [modules.app_service]")?;
    ensure!(
        app_service.enabled,
        "Step 2 Tier 3 boot suite requires [modules.app_service].enabled = true"
    );
    validate_runtime_socket(&app_service.socket)?;
    validate_finite_stop_timeout(&app_service.stop_timeout)?;
    validate_service_message(&app_service.message)?;

    let manifest_dir = match manifest_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let tmpdir = ensure_confined_dir(&scratch_dir.join("tmp"))?;
    let staged =
        build_and_sign_step2_seed(&manifest, &manifest_dir, lock_path, &scratch_dir, &tmpdir)?;

    let happy_report = run_happy_cold_boot(
        &staged.tier3_assets,
        &staged.store_disk,
        &staged.run_dir,
        &staged.signed_bytes,
        &staged.seed_sha256,
        &staged.rustup_dir,
        &tmpdir,
    )?;
    let happy_passed = evaluate_happy_tier3(&happy_report, &app_service.message);

    let mut cases = vec![Tier3CaseOutcome {
        name: "cold-boot-3products-and-e1".into(),
        passed: happy_passed,
        expectation: "Tier 3 signed 3-product cold boot into Arch systemd + m1-probe + E1 offline stock rustup".into(),
        failed_phase: happy_report.failed_step.clone(),
        error_kind: None,
        error: happy_report.error.clone(),
    }];

    cases.extend(run_e7_manifest_rejection_cases(
        &staged.tier3_assets,
        &staged.store_disk,
        &staged.run_dir,
        &staged.unsigned,
        &staged.signed_bytes,
        &staged.seed_sha256,
        &staged.sk,
        &tmpdir,
    )?);

    let ok = cases.iter().all(|c| c.passed);
    Ok(Tier3SuiteReport {
        ok,
        work_dir: staged.run_dir.display().to_string(),
        seed_sha256: staged.seed_sha256,
        vmlinuz_sha256: staged.tier3_assets.vmlinuz_sha256,
        tier3_initrd_sha256: staged.tier3_assets.initrd_sha256,
        base_erofs_verity_digest: staged.built.base_erofs_verity_digest,
        base_abi_id: staged.built.base_abi_id,
        apps_erofs_verity_digest: staged.built.apps_erofs_verity_digest,
        config_erofs_verity_digest: staged.built.config_erofs_verity_digest,
        pgp_verified_packages: staged.pgp_verified_packages,
        happy_report,
        cases,
    })
}

fn build_and_sign_step2_seed(
    manifest: &HostManifest,
    manifest_dir: &Path,
    lock_path: &Path,
    scratch_dir: &Path,
    tmpdir: &Path,
) -> Result<BuiltStep2Seed> {
    let (lock, lock_sha256, lock_dir) = SeedLock::from_file(lock_path)?;
    let cache_dir = confine_scratch_path(&scratch_dir.join("cache"))?;
    let verified = lock.verify_cache(&cache_dir, &lock_dir)?;

    let baseline_bytes =
        read_confined_fixture_file(manifest_dir, &manifest.base.vendor_units_baseline)
            .context("reading confined vendor units baseline")?;
    let baseline_text =
        String::from_utf8(baseline_bytes).context("vendor units baseline is not UTF-8")?;
    let vendor_baseline: VendorUnitsBaseline =
        toml::from_str(&baseline_text).context("parsing vendor units baseline TOML")?;
    vendor_baseline.validate()?;

    let (sk, pk) = ensure_host_signing_key(scratch_dir)?;
    let loam_init = build_fhs_binary("loam-init", scratch_dir, tmpdir)?;
    let loam_agent = build_fhs_binary("loam-agent", scratch_dir, tmpdir)?;

    let run_dir = create_unique_subdir(scratch_dir, "tier3")?;
    let builder_assets = pack_builder_assets(
        &verified.arch,
        &loam_init,
        &loam_agent,
        &run_dir.join("boot-builder"),
    )?;

    let in_dir = ensure_confined_dir(&run_dir.join("in"))?;
    let (boot_critical_digest, state_digest, app_entry_name, app_entry) =
        stage_builder_inputs(manifest, &lock, &verified, &vendor_baseline, &in_dir)?;

    let store_disk = create_sparse_raw_disk(&run_dir.join("seed-store.ext4"), STORE_SIZE_BYTES)?;
    let overlay = create_builder_overlay(
        &verified.builder_image,
        &run_dir.join("builder-overlay.qcow2"),
        tmpdir,
    )?;
    let built: BuildStep2Report = run_builder_kvm_json(
        &builder_assets,
        &overlay,
        Some(&store_disk),
        &verified.cargo_home,
        &in_dir,
        "build-step2",
        tmpdir,
    )
    .context("running disposable Arch builder guest (build-step2)")?;
    ensure!(built.ok, "builder build-step2 returned ok=false");

    // Host recomputes expected base.abi_id from target + verified base digest (S7).
    let expected_abi_payload = to_jcs_bytes(&serde_json::json!({
        "base_erofs_verity_digest": built.base_erofs_verity_digest,
        "target": manifest.host.target,
    }))?;
    let expected_abi_id = format!("sha256:{}", sha256_hex(&expected_abi_payload));
    ensure!(
        built.base_abi_id == expected_abi_id,
        "builder base_abi_id '{}' != host-recomputed '{expected_abi_id}'",
        built.base_abi_id
    );

    // Pack Tier 3 verifier initrd strictly from finalized modules.dep closure (S13),
    // before constructing/signing seed.json so initrd_sha256 stays non-circular.
    let expectation = TrustExpectation {
        host: manifest.host.name.clone(),
        target: manifest.host.target.clone(),
    };
    let tier3_assets = pack_tier3_assets(
        &verified.arch,
        &loam_init,
        &pk,
        &expectation,
        &built.finalize.tier3_modules,
        &run_dir.join("boot-tier3"),
    )?;

    let unsigned = build_unsigned_seed(
        manifest,
        &built,
        &tier3_assets,
        &boot_critical_digest,
        &state_digest,
        &lock_sha256,
        app_entry_name,
        app_entry,
    );
    let (_signed, signed_bytes, seed_sha256) = sign_seed(unsigned.clone(), &sk, KEY_ID)?;
    write_new_scratch_file(&run_dir.join("seed.json"), &signed_bytes)?;
    let locked_rustup_mirror =
        stage_locked_tier3_rustup_mirror(&lock, &verified, &run_dir.join("locked-rustup-mirror"))?;

    Ok(BuiltStep2Seed {
        run_dir,
        store_disk,
        tier3_assets,
        built,
        unsigned,
        signed_bytes,
        seed_sha256,
        sk,
        rustup_dir: locked_rustup_mirror,
        pgp_verified_packages: verified.arch.pgp_signers.len(),
    })
}

fn ensure_host_signing_key(scratch_dir: &Path) -> Result<([u8; 32], [u8; 32])> {
    let keys_dir = ensure_confined_dir(&scratch_dir.join("keys"))?;
    let key_path = confine_scratch_file(&keys_dir.join("m1-host.ed25519"))?;
    if key_path.is_file() {
        let mut raw = Vec::new();
        open_readonly_scratch_file(&key_path)?.read_to_end(&mut raw)?;
        let sk: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("signing key {} must be 32 bytes", key_path.display()))?;
        let pk = public_key_from_secret(&sk);
        return Ok((sk, pk));
    }
    let (sk, pk) = generate_ed25519_keypair()?;
    let (_path, mut file) = create_exclusive_scratch_file(&key_path)?;
    file.write_all(&sk)?;
    file.sync_all()?;
    Ok((sk, pk))
}

fn stage_builder_inputs(
    manifest: &HostManifest,
    lock: &SeedLock,
    verified: &VerifiedSeedCache,
    vendor_baseline: &VendorUnitsBaseline,
    in_dir: &Path,
) -> Result<(String, String, String, AppEntry)> {
    let app_service = manifest
        .modules
        .app_service
        .as_ref()
        .context("host manifest missing [modules.app_service]")?;
    let app_spec = manifest
        .apps
        .get(&app_service.app)
        .with_context(|| format!("undeclared app '{}'", app_service.app))?;
    ensure!(
        app_spec.source == "workspace:m1-probe-svc",
        "Step 2 supports only app source 'workspace:m1-probe-svc', got '{}'",
        app_spec.source
    );
    let app_ref = AppRef {
        app: app_service.app.clone(),
        rel_path: app_spec.binary.clone(),
    };
    app_ref.validate()?;
    let app_entry = AppEntry {
        rel_root: app_service.app.clone(),
        binary: format!("{}/{}", app_service.app, app_spec.binary),
    };
    app_entry.validate(&app_service.app)?;

    stage_locked_mirror_hardlinks(lock, verified, in_dir)?;

    let keyring_filename = lock
        .packages
        .iter()
        .find(|p| p.name == lock.arch_archive.keyring_package)
        .map(|p| p.filename.clone())
        .context("keyring package missing from seed lock")?;
    let locked_pkgs: Vec<serde_json::Value> = lock
        .packages
        .iter()
        .map(|p| {
            serde_json::json!({
                "repo": p.repo,
                "name": p.name,
                "version": p.version,
                "filename": p.filename,
            })
        })
        .collect();
    let req = serde_json::json!({
        "target": lock.target,
        "expected_kernel_release": EXPECTED_KERNEL_RELEASE,
        "keyring_filename": keyring_filename,
        "packages": locked_pkgs,
        "rust_toolchain": lock.rustup_offline_fixture.toolchain,
        "app_name": app_service.app,
        "app_binary_rel": app_spec.binary,
    });
    write_new_scratch_file(
        &in_dir.join("build-request.json"),
        &serde_json::to_vec_pretty(&req)?,
    )?;
    write_new_scratch_file(
        &in_dir.join("vendor-units-baseline.json"),
        &serde_json::to_vec(vendor_baseline)?,
    )?;

    stage_workspace_sources(&in_dir.join("workspace"))?;

    let (boot_critical_digest, state_digest) = stage_config_tree(
        manifest,
        app_service,
        &app_ref,
        &lock.rustup_offline_fixture.toolchain,
        &in_dir.join("config-tree"),
    )?;
    Ok((
        boot_critical_digest,
        state_digest,
        app_service.app.clone(),
        app_entry,
    ))
}

/// Exposes ONLY the verified locked Arch repo DBs, packages, signatures, and
/// locked rustup toolchain tarballs via zero-copy `linkat` hardlinks, verifying
/// every staged destination's SHA-256 against the lock after linking (S5, R3-3).
fn stage_locked_mirror_hardlinks(
    lock: &SeedLock,
    verified: &VerifiedSeedCache,
    in_dir: &Path,
) -> Result<()> {
    let arch_dst = ensure_confined_dir(&in_dir.join("locked-arch"))?;
    for repo in &lock.repos {
        let repo_dir = ensure_confined_dir(&arch_dst.join(&repo.name))?;
        let db_src = verified
            .arch
            .repo_dbs
            .get(&repo.name)
            .context("verified repo db missing")?;
        let dst =
            hardlink_to_new_scratch_file(db_src, &repo_dir.join(format!("{}.db", repo.name)))?;
        verify_file_sha256(&dst, &repo.db_sha256)?;
    }
    for pkg in &lock.packages {
        let repo_dir = ensure_confined_dir(&arch_dst.join(&pkg.repo))?;
        let pkg_src = verified
            .arch
            .packages
            .get(&pkg.name)
            .context("verified pkg missing")?;
        let sig_src = verified
            .arch
            .signatures
            .get(&pkg.name)
            .context("verified sig missing")?;
        let dst_pkg = hardlink_to_new_scratch_file(pkg_src, &repo_dir.join(&pkg.filename))?;
        verify_file_sha256(&dst_pkg, &pkg.sha256)?;
        let dst_sig =
            hardlink_to_new_scratch_file(sig_src, &repo_dir.join(format!("{}.sig", pkg.filename)))?;
        verify_file_sha256(&dst_sig, &pkg.pgpsig_sha256)?;
    }

    let rustup_dst = ensure_confined_dir(&in_dir.join("locked-rustup"))?;
    let r = &lock.rustup_offline_fixture;
    let dated_src = verified.rustup_dir.join("dist").join(&r.dist_date);
    for comp in &r.components {
        let dst = hardlink_to_new_scratch_file(
            &dated_src.join(&comp.filename),
            &rustup_dst.join(&comp.filename),
        )?;
        verify_file_sha256(&dst, &comp.sha256)?;
    }
    Ok(())
}

/// Stages ONLY the locked rustup mirror files into a per-run directory via
/// `linkat` hardlinks and verifies every staged file's SHA-256 against the lock
/// so Tier 3 E1 never sees unverified or previously cached toolchains (R2-3, R3-3).
fn stage_locked_tier3_rustup_mirror(
    lock: &SeedLock,
    verified: &VerifiedSeedCache,
    dst_mirror: &Path,
) -> Result<PathBuf> {
    let r = &lock.rustup_offline_fixture;
    let dst_mirror = ensure_confined_dir(dst_mirror)?;
    let dst_dist = ensure_confined_dir(&dst_mirror.join("dist"))?;
    let dst_dated = ensure_confined_dir(&dst_dist.join(&r.dist_date))?;

    let dst_init = hardlink_to_new_scratch_file(
        &verified.rustup_dir.join("rustup-init"),
        &dst_mirror.join("rustup-init"),
    )?;
    verify_file_sha256(&dst_init, &r.rustup_init_sha256)?;

    let chan_name = format!("channel-rust-{}.toml", r.toolchain);
    let dst_chan = hardlink_to_new_scratch_file(
        &verified.rustup_dir.join("dist").join(&chan_name),
        &dst_dist.join(&chan_name),
    )?;
    verify_file_sha256(&dst_chan, &r.channel_toml_sha256)?;

    let sidecar_name = format!("{chan_name}.sha256");
    let dst_sidecar = hardlink_to_new_scratch_file(
        &verified.rustup_dir.join("dist").join(&sidecar_name),
        &dst_dist.join(&sidecar_name),
    )?;
    verify_file_sha256(&dst_sidecar, &r.channel_toml_sidecar_sha256)?;

    let dated_src = verified.rustup_dir.join("dist").join(&r.dist_date);
    for comp in &r.components {
        let dst = hardlink_to_new_scratch_file(
            &dated_src.join(&comp.filename),
            &dst_dated.join(&comp.filename),
        )?;
        verify_file_sha256(&dst, &comp.sha256)?;
    }
    Ok(dst_mirror)
}

fn stage_config_tree(
    manifest: &HostManifest,
    app_service: &crate::schema::AppServiceOptions,
    app_ref: &AppRef,
    rust_toolchain: &str,
    cfg_dir: &Path,
) -> Result<(String, String)> {
    let cfg_dir = ensure_confined_dir(cfg_dir)?;
    let host_json = to_jcs_bytes(&serde_json::json!({
        "name": manifest.host.name,
        "machine_id": manifest.host.machine_id,
    }))?;
    let accounts_json = to_jcs_bytes(&serde_json::json!({
        "groups": manifest.accounts.groups,
        "users": manifest.accounts.users,
    }))?;
    let mut runner_names: Vec<String> = manifest
        .runners
        .iter()
        .map(|r| format!("{}.service", r.name))
        .collect();
    runner_names.sort();
    let boot_json = to_jcs_bytes(&serde_json::json!({
        "format": 1,
        "runners": runner_names,
    }))?;
    let app_svc_json = to_jcs_bytes(&serde_json::json!({
        "unit_name": "m1-probe.service",
        "app_ref": app_ref,
        "socket": app_service.socket,
        "message": app_service.message,
        "stop_timeout": app_service.stop_timeout,
    }))?;

    write_new_scratch_file(&cfg_dir.join("host.json"), &host_json)?;
    write_new_scratch_file(&cfg_dir.join("accounts.json"), &accounts_json)?;
    write_new_scratch_file(&cfg_dir.join("boot.json"), &boot_json)?;
    write_new_scratch_file(&cfg_dir.join("app-service.json"), &app_svc_json)?;
    write_new_scratch_file(
        &cfg_dir.join("tier3-probe.sh"),
        TIER3_PROBE_SCRIPT.as_bytes(),
    )?;
    write_new_scratch_file(&cfg_dir.join("e1-toolchain.txt"), rust_toolchain.as_bytes())?;

    // Hash ONLY boot-critical identity & accounts projection (S14), leaving
    // live service config (app_service, message) outside boot_critical_digest.
    let boot_critical_payload = to_jcs_bytes(&serde_json::json!({
        "host": String::from_utf8_lossy(&host_json),
        "accounts": String::from_utf8_lossy(&accounts_json),
    }))?;
    let boot_critical_digest = format!("sha256:{}", sha256_hex(&boot_critical_payload));
    let state_digest = format!("sha256:{}", sha256_hex(&accounts_json));
    Ok((boot_critical_digest, state_digest))
}

fn stage_workspace_sources(dst_ws: &Path) -> Result<()> {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .context("locating workspace root")?;
    let dst_ws = ensure_confined_dir(dst_ws)?;
    for file in ["Cargo.toml", "Cargo.lock"] {
        let data = fs::read(workspace_root.join(file))
            .with_context(|| format!("reading workspace {file}"))?;
        write_new_scratch_file(&dst_ws.join(file), &data)?;
    }
    for member in [
        "loam-core",
        "loam",
        "loam-init",
        "loam-agent",
        "m1-probe-svc",
    ] {
        let src_crate = workspace_root.join("crates").join(member);
        let dst_crate = ensure_confined_dir(&dst_ws.join("crates").join(member))?;
        let toml_bytes = fs::read(src_crate.join("Cargo.toml"))?;
        write_new_scratch_file(&dst_crate.join("Cargo.toml"), &toml_bytes)?;
        copy_host_src_tree(&src_crate.join("src"), &dst_crate.join("src"))?;
    }
    Ok(())
}

fn copy_host_src_tree(src: &Path, dst: &Path) -> Result<()> {
    let dst = ensure_confined_dir(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let target = dst.join(entry.file_name());
        if meta.file_type().is_dir() {
            copy_host_src_tree(&path, &target)?;
        } else if meta.file_type().is_file() {
            let bytes = fs::read(&path)?;
            write_new_scratch_file(&target, &bytes)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_unsigned_seed(
    manifest: &HostManifest,
    built: &BuildStep2Report,
    tier3_assets: &PackedSingleInitrd,
    boot_critical_digest: &str,
    state_digest: &str,
    lock_sha256: &str,
    app_name: String,
    app_entry: AppEntry,
) -> UnsignedSeedManifest {
    let mut entries = BTreeMap::new();
    entries.insert(app_name, app_entry);
    UnsignedSeedManifest {
        format: 1,
        target: manifest.host.target.clone(),
        host: manifest.host.name.clone(),
        policy_epoch: 1,
        products: SeedProducts {
            base: BaseProduct {
                erofs_verity_digest: built.base_erofs_verity_digest.clone(),
                image_format: EROFS_IMAGE_FORMAT.into(),
                kernel_sha256: format!("sha256:{}", tier3_assets.vmlinuz_sha256),
                initrd_sha256: format!("sha256:{}", tier3_assets.initrd_sha256),
                abi_id: built.base_abi_id.clone(),
            },
            apps: AppsProduct {
                erofs_verity_digest: built.apps_erofs_verity_digest.clone(),
                image_format: EROFS_IMAGE_FORMAT.into(),
                requires_base: built.base_abi_id.clone(),
                entries,
            },
            config: ConfigProduct {
                erofs_verity_digest: built.config_erofs_verity_digest.clone(),
                image_format: EROFS_IMAGE_FORMAT.into(),
                boot_critical_digest: boot_critical_digest.to_string(),
            },
            state: StateProduct {
                digest: state_digest.to_string(),
            },
        },
        evidence: SeedEvidence {
            host_git_rev: None,
            lock_sha256: format!("sha256:{lock_sha256}"),
            built_at: "2026-12-29T00:00:00Z".into(),
        },
    }
}

fn run_happy_cold_boot(
    assets: &PackedSingleInitrd,
    store_disk: &Path,
    run_dir: &Path,
    signed_bytes: &[u8],
    seed_sha256: &str,
    rustup_dir: &Path,
    tmpdir: &Path,
) -> Result<Tier3HappyReport> {
    let manifest_erofs = build_manifest_erofs_disk(signed_bytes, None)?;
    let manifest_img =
        write_new_scratch_file(&run_dir.join("manifest-happy.erofs"), &manifest_erofs)?;
    run_tier3_kvm_json(
        assets,
        store_disk,
        &manifest_img,
        seed_sha256,
        Some(rustup_dir),
        TIER3_HAPPY_TIMEOUT,
        tmpdir,
    )
    .context("running happy Tier 3 signed 3-product cold boot + E1 guest")
}

struct NegativeCaseInput {
    name: &'static str,
    seed_bytes: Vec<u8>,
    auth_policy: Option<Vec<u8>>,
    cmdline_seed: String,
    expected_kind: &'static str,
    expectation: &'static str,
}

fn build_e7_negative_inputs(
    unsigned: &UnsignedSeedManifest,
    signed_bytes: &[u8],
    seed_sha256: &str,
    trusted_sk: &[u8; 32],
) -> Result<Vec<NegativeCaseInput>> {
    let (rogue_sk, _rogue_pk) = generate_ed25519_keypair()?;

    let mut case1_bytes = signed_bytes.to_vec();
    case1_bytes.push(b' ');

    let case2_bytes = String::from_utf8(signed_bytes.to_vec())?
        .replace("\"policy_epoch\":1", "\"policy_epoch\":2")
        .into_bytes();
    let case2_sha = sha256_hex(&case2_bytes);

    let (_, case3a_bytes, case3a_sha) = sign_seed(unsigned.clone(), &rogue_sk, "rogue-key")?;

    let mut wrong_host = unsigned.clone();
    wrong_host.host = "other-host".into();
    let (_, case3b_bytes, case3b_sha) = sign_seed(wrong_host, trusted_sk, KEY_ID)?;

    let mut wrong_target = unsigned.clone();
    wrong_target.target = "aarch64-linux-gnu".into();
    let (_, case3c_bytes, case3c_sha) = sign_seed(wrong_target, trusted_sk, KEY_ID)?;

    let policy4a = serde_json::to_vec(&AuthPolicy {
        format: 1,
        min_policy_epoch: 2,
        authorized_seeds: None,
    })?;
    let policy4b = serde_json::to_vec(&AuthPolicy {
        format: 1,
        min_policy_epoch: 1,
        authorized_seeds: Some(vec!["0".repeat(64)]),
    })?;

    let mut bad_abi = unsigned.clone();
    bad_abi.products.apps.requires_base = format!("sha256:{}", "f".repeat(64));
    let (_, abi_bytes, abi_sha) = sign_seed(bad_abi, trusted_sk, KEY_ID)?;

    Ok(vec![
        NegativeCaseInput {
            name: "e7-case1-digest-mismatch",
            seed_bytes: case1_bytes,
            auth_policy: None,
            cmdline_seed: seed_sha256.to_string(),
            expected_kind: "seed_digest_mismatch",
            expectation: "mutated seed.json with original loam.seed rejected before signature check",
        },
        NegativeCaseInput {
            name: "e7-case2-invalid-signature",
            seed_bytes: case2_bytes,
            auth_policy: None,
            cmdline_seed: case2_sha,
            expected_kind: "invalid_signature",
            expectation: "mutated seed.json with matching loam.seed rejected by Ed25519 signature verification",
        },
        NegativeCaseInput {
            name: "e7-case3a-untrusted-key",
            seed_bytes: case3a_bytes,
            auth_policy: None,
            cmdline_seed: case3a_sha,
            expected_kind: "invalid_signature",
            expectation: "validly signed seed.json from untrusted Ed25519 key rejected",
        },
        NegativeCaseInput {
            name: "e7-case3b-binding-mismatch",
            seed_bytes: case3b_bytes,
            auth_policy: None,
            cmdline_seed: case3b_sha,
            expected_kind: "binding_mismatch",
            expectation: "validly signed seed.json for wrong host rejected against embedded initrd expectation",
        },
        NegativeCaseInput {
            name: "e7-case3c-target-mismatch",
            seed_bytes: case3c_bytes,
            auth_policy: None,
            cmdline_seed: case3c_sha,
            expected_kind: "binding_mismatch",
            expectation: "validly signed seed.json for wrong target rejected against embedded initrd expectation",
        },
        NegativeCaseInput {
            name: "e7-case4a-retired-epoch",
            seed_bytes: signed_bytes.to_vec(),
            auth_policy: Some(policy4a),
            cmdline_seed: seed_sha256.to_string(),
            expected_kind: "replay_rejected",
            expectation: "retired policy_epoch < min_policy_epoch rejected",
        },
        NegativeCaseInput {
            name: "e7-case4b-unlisted-seed",
            seed_bytes: signed_bytes.to_vec(),
            auth_policy: Some(policy4b),
            cmdline_seed: seed_sha256.to_string(),
            expected_kind: "replay_rejected",
            expectation: "seed absent from authorized_seeds rollback allowlist rejected",
        },
        NegativeCaseInput {
            name: "e7-abi-mismatch",
            seed_bytes: abi_bytes,
            auth_policy: None,
            cmdline_seed: abi_sha,
            expected_kind: "abi_mismatch",
            expectation: "apps.requires_base != base.abi_id rejected before mount",
        },
    ])
}

#[allow(clippy::too_many_arguments)]
fn run_e7_manifest_rejection_cases(
    assets: &PackedSingleInitrd,
    store_disk: &Path,
    run_dir: &Path,
    unsigned: &UnsignedSeedManifest,
    signed_bytes: &[u8],
    seed_sha256: &str,
    trusted_sk: &[u8; 32],
    tmpdir: &Path,
) -> Result<Vec<Tier3CaseOutcome>> {
    let inputs = build_e7_negative_inputs(unsigned, signed_bytes, seed_sha256, trusted_sk)?;
    let mut out = Vec::with_capacity(inputs.len());
    for case in inputs {
        let erofs = build_manifest_erofs_disk(&case.seed_bytes, case.auth_policy.as_deref())?;
        let img = write_new_scratch_file(
            &run_dir.join(format!("manifest-{}.erofs", case.name)),
            &erofs,
        )?;
        let report: Tier3InitRejectionReport = run_tier3_kvm_json(
            assets,
            store_disk,
            &img,
            &case.cmdline_seed,
            None,
            TIER3_NEG_TIMEOUT,
            tmpdir,
        )
        .with_context(|| format!("running Tier 3 negative case {}", case.name))?;

        let passed = evaluate_tier3_rejection(&report, "verify_seed", case.expected_kind);
        out.push(Tier3CaseOutcome {
            name: case.name.to_string(),
            passed,
            expectation: case.expectation.to_string(),
            failed_phase: report.failed_phase,
            error_kind: report.error_kind,
            error: report.error,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn run_tier3_kvm_json<T: for<'de> Deserialize<'de>>(
    assets: &PackedSingleInitrd,
    store_disk: &Path,
    manifest_disk: &Path,
    seed_sha256: &str,
    rustup_dir: Option<&Path>,
    timeout: Duration,
    tmpdir: &Path,
) -> Result<T> {
    verify_file_sha256(&assets.vmlinuz_path, &assets.vmlinuz_sha256)
        .context("verifying Tier 3 vmlinuz sha256 before QEMU launch")?;
    verify_file_sha256(&assets.initrd_path, &assets.initrd_sha256)
        .context("verifying Tier 3 initrd sha256 before QEMU launch")?;
    let store = confine_scratch_file(store_disk)?;
    let manifest = confine_scratch_file(manifest_disk)?;

    let e1_flag = if rustup_dir.is_some() {
        " loam.e1_probe=1"
    } else {
        ""
    };
    let mem = if rustup_dir.is_some() {
        "2048M"
    } else {
        "512M"
    };
    let append = format!(
        "console=ttyS0 panic=-1 quiet systemd.show_status=false loam.mode=tier3-boot loam.seed={seed_sha256}{e1_flag}"
    );

    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.env("TMPDIR", tmpdir)
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-m",
            mem,
            "-smp",
            "2",
            "-nographic",
            "-no-reboot",
            "-nodefaults",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-kernel",
        ])
        .arg(&assets.vmlinuz_path)
        .arg("-initrd")
        .arg(&assets.initrd_path)
        .arg("-append")
        .arg(&append)
        .arg("-drive")
        .arg(format!(
            "file={},format=raw,if=virtio,readonly=on",
            store.display()
        ))
        .arg("-drive")
        .arg(format!(
            "file={},format=raw,if=virtio,readonly=on",
            manifest.display()
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(rdir) = rustup_dir {
        let rdir = confine_scratch_path(rdir)?;
        cmd.arg("-virtfs").arg(format!(
            "local,path={},mount_tag=loam_rustup,security_model=none,readonly=on",
            rdir.display()
        ));
    }

    run_qemu_and_parse_json(cmd, timeout)
}

fn create_sparse_raw_disk(path: &Path, size_bytes: u64) -> Result<PathBuf> {
    let (norm, file) = create_exclusive_scratch_file(path)?;
    file.set_len(size_bytes)?;
    file.sync_all()?;
    Ok(norm)
}
