use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use composefs::INLINE_CONTENT_MAX_V0;
use composefs::erofs::writer::{ValidatedFileSystem, mkfs_erofs};
use composefs::fs::read_filesystem_filtered;
use composefs::fsverity::{Algorithm, FsVerityHashValue, Sha256HashValue, compute_verity};
use composefs::repository::{Repository, RepositoryConfig};
use loam_core::app_ref::validate_confined_rel_path;
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::{AgentFinalizeSummary, LockedPkgSpec, ProductExternalObjectAnchor};
use loam_core::seed::sha256_hex;
use loam_core::units_manifest::STATIC_TRUSTED_BASE_UNIT_TEXTS;
use loam_core::vendor_units::VendorUnitsBaseline;
use rustix::fs::{AtFlags, CWD, Mode, OFlags, Timespec, Timestamps, openat, utimensat};
use rustix::mount::{MountFlags, UnmountFlags, mount, mount_remount, unmount};
use serde::{Deserialize, Serialize};

use crate::elf_abi::verify_elf_abi_in_base;
use crate::finalize::{copy_tree, finalize_arch_base};
use crate::openzfs::build_and_install_openzfs_into_base;
use crate::pacman::install_locked_base;

const DETERMINISTIC_CARGO_RUSTFLAGS: &str = "--remap-path-prefix=/mnt/loam-build/src=/loam-src --remap-path-prefix=/mnt/loam-build/cargo-home=/loam-cargo";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildStep2Request {
    pub target: String,
    pub expected_kernel_release: String,
    pub keyring_filename: String,
    pub packages: Vec<LockedPkgSpec>,
    pub zfs_version: String,
    pub zfs_tarball_filename: String,
    pub zfs_build_packages: Vec<LockedPkgSpec>,
    pub rust_toolchain: String,
    pub app_name: String,
    pub app_binary_rel: String,
}

#[derive(Debug, Serialize)]
pub struct BuildStep2Report {
    pub ok: bool,
    pub base_erofs_verity_digest: String,
    pub base_abi_id: String,
    pub apps_erofs_verity_digest: String,
    pub config_erofs_verity_digest: String,
    pub m1_probe_elf_interp: String,
    pub m1_probe_needed: Vec<String>,
    pub m1_probe_verneed_count: usize,
    pub finalize: AgentFinalizeSummary,
    pub external_objects: BTreeMap<String, ProductExternalObjectAnchor>,
}

pub fn run_build_step2(
    in_dir: &Path,
    cargo_home_ro: &Path,
    store_dev: &Path,
) -> Result<BuildStep2Report> {
    let req_bytes =
        fs::read(in_dir.join("build-request.json")).context("reading build-request.json")?;
    let req: BuildStep2Request =
        serde_json::from_slice(&req_bytes).context("parsing build-request.json")?;
    let baseline_bytes = fs::read(in_dir.join("vendor-units-baseline.json"))
        .context("reading vendor-units-baseline.json")?;
    let vendor_baseline: VendorUnitsBaseline =
        serde_json::from_slice(&baseline_bytes).context("parsing vendor-units-baseline.json")?;

    let mkfs = Command::new("/usr/bin/mke2fs")
        .args(["-t", "ext4", "-O", "verity", "-b", "4096", "-F"])
        .arg(store_dev)
        .output()
        .context("running mke2fs -t ext4 -O verity")?;
    ensure!(
        mkfs.status.success(),
        "mke2fs failed ({}): {}",
        mkfs.status,
        String::from_utf8_lossy(&mkfs.stderr)
    );

    let store_mnt = Path::new("/mnt/store");
    fs::create_dir_all(store_mnt)?;
    mount(store_dev, store_mnt, "ext4", MountFlags::empty(), None)
        .with_context(|| format!("mounting {}", store_dev.display()))?;

    let build_res = build_all_products(&req, &vendor_baseline, in_dir, cargo_home_ro, store_mnt);
    rustix::fs::sync();
    let umount_res = unmount(store_mnt, UnmountFlags::empty()).context("unmounting /mnt/store");
    let mut report = build_res?;
    umount_res?;
    for (product, anchor) in &mut report.external_objects {
        let obj_rel = format!(
            "/repo/objects/{}/{}",
            &anchor.obj_verity_digest[..2],
            &anchor.obj_verity_digest[2..]
        );
        anchor.first_block = query_first_block_via_debugfs(store_dev, &obj_rel)
            .with_context(|| format!("querying ext4 first block for {product} object {obj_rel}"))?;
    }
    Ok(report)
}

fn build_all_products(
    req: &BuildStep2Request,
    vendor_baseline: &VendorUnitsBaseline,
    in_dir: &Path,
    cargo_home_ro: &Path,
    store_mnt: &Path,
) -> Result<BuildStep2Report> {
    let repo_path = store_mnt.join("repo");
    let (repo, created) = Repository::<Sha256HashValue>::init_path(
        CWD,
        &repo_path,
        RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()),
    )
    .context("initializing composefs repository")?;
    ensure!(created, "expected fresh composefs repository");
    repo.require_verity()?;
    let repo = Arc::new(repo);

    let work = Path::new("/var/tmp/loam-work");
    let _ = fs::remove_dir_all(work);
    let base_root = work.join("base-root");
    fs::create_dir_all(&base_root)?;

    let mut pacman_invocations = 0u64;
    let mut cargo_invocations = 0u64;
    let finalize = assemble_and_finalize_base_usr(
        &base_root,
        in_dir,
        cargo_home_ro,
        work,
        &req.expected_kernel_release,
        &req.rust_toolchain,
        &req.keyring_filename,
        &req.packages,
        &req.zfs_version,
        &req.zfs_tarball_filename,
        &req.zfs_build_packages,
        vendor_baseline,
        &mut pacman_invocations,
        &mut cargo_invocations,
    )?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("creating tokio runtime for composefs ingestion")?;

    // S12: Ingest and freeze the finalized base /usr BEFORE compiling app code,
    // and bind-mount base/usr read-only during app compilation so Cargo build
    // scripts can never mutate trusted /usr contents.
    let base_usr = base_root.join("usr");
    let base_digest = rt.block_on(ingest_dir_to_repo(&repo, &base_usr))?;
    mount(&base_usr, &base_usr, "", MountFlags::BIND, None)
        .context("bind-mounting finalized base/usr before app build")?;
    mount_remount(&base_usr, MountFlags::BIND | MountFlags::RDONLY, "")
        .context("remounting finalized base/usr read-only before app build")?;
    let probe_res = build_and_verify_m1_probe_in_base(
        &req.rust_toolchain,
        in_dir,
        cargo_home_ro,
        &base_root,
        work,
        &mut cargo_invocations,
    );
    let umount_usr = unmount(&base_usr, UnmountFlags::DETACH);
    let (m1_probe_bin, elf_interp, elf_needed, verneed_count) = probe_res?;
    umount_usr.context("unmounting read-only base/usr after app build")?;

    let app_root_rel = validate_confined_rel_path(&req.app_name, "app_name")?;
    let app_bin_rel = validate_confined_rel_path(&req.app_binary_rel, "app_binary_rel")?;
    let apps_root = work.join("apps-root");
    let probe_dst = apps_root.join(&app_root_rel).join(&app_bin_rel);
    fs::create_dir_all(probe_dst.parent().expect("parent"))?;
    fs::copy(&m1_probe_bin, &probe_dst)?;
    fs::set_permissions(&probe_dst, fs::Permissions::from_mode(0o755))?;
    normalize_epoch0_tree(&apps_root)?;

    let config_root = work.join("config-root");
    copy_tree(&in_dir.join("config-tree"), &config_root)?;
    normalize_dir_modes_0755(&config_root)?;
    normalize_epoch0_tree(&config_root)?;

    let apps_digest = rt.block_on(ingest_dir_to_repo(&repo, &apps_root))?;
    let config_digest = rt.block_on(ingest_dir_to_repo(&repo, &config_root))?;

    let app_rel_str = format!("{}/{}", app_root_rel.display(), app_bin_rel.display());
    let external_objects = collect_external_object_anchors(
        &repo_path,
        &base_usr,
        &apps_root,
        &config_root,
        &app_rel_str,
    )?;

    let base_erofs_verity_digest = format!("fsverity-sha256:{}", base_digest.to_hex());
    let abi_payload = to_jcs_bytes(&serde_json::json!({
        "base_erofs_verity_digest": base_erofs_verity_digest,
        "target": req.target,
    }))?;
    let base_abi_id = format!("sha256:{}", sha256_hex(&abi_payload));

    Ok(BuildStep2Report {
        ok: true,
        base_erofs_verity_digest,
        base_abi_id,
        apps_erofs_verity_digest: format!("fsverity-sha256:{}", apps_digest.to_hex()),
        config_erofs_verity_digest: format!("fsverity-sha256:{}", config_digest.to_hex()),
        m1_probe_elf_interp: elf_interp,
        m1_probe_needed: elf_needed,
        m1_probe_verneed_count: verneed_count,
        finalize,
        external_objects,
    })
}

fn collect_external_object_anchors(
    repo_path: &Path,
    base_usr_dir: &Path,
    apps_root: &Path,
    config_root: &Path,
    app_rel_path: &str,
) -> Result<BTreeMap<String, ProductExternalObjectAnchor>> {
    let specs = [
        ("base", base_usr_dir, "share/loam/vendor-etc/ld.so.cache"),
        ("apps", apps_root, app_rel_path),
        ("config", config_root, "accounts.json"),
    ];
    let mut anchors = BTreeMap::new();
    let mut seen_digests = BTreeSet::new();
    for (product, root, rel_path) in specs {
        let full = root.join(rel_path);
        let meta = fs::symlink_metadata(&full)
            .with_context(|| format!("lstat {product} external anchor {}", full.display()))?;
        ensure!(
            meta.file_type().is_file() && !meta.file_type().is_symlink(),
            "{product} external anchor '{}' must be a regular file",
            full.display()
        );
        let bytes = fs::read(&full)
            .with_context(|| format!("reading {product} external anchor {}", full.display()))?;
        ensure!(
            bytes.len() > INLINE_CONTENT_MAX_V0 && bytes.len() >= 32,
            "{product} external anchor '{rel_path}' ({} bytes) must exceed composefs inline limit ({INLINE_CONTENT_MAX_V0})",
            bytes.len()
        );
        let verity_hex = compute_verity::<Sha256HashValue>(&bytes).to_hex();
        let obj_path = repo_path
            .join("objects")
            .join(&verity_hex[..2])
            .join(&verity_hex[2..]);
        ensure!(
            obj_path.is_file(),
            "{product} external backing object '{}' missing in composefs store",
            obj_path.display()
        );
        ensure!(
            seen_digests.insert(verity_hex.clone()),
            "{product} external backing object digest collided with another product"
        );
        anchors.insert(
            product.to_string(),
            ProductExternalObjectAnchor {
                rel_path: rel_path.to_string(),
                obj_verity_digest: verity_hex,
                file_size: bytes.len() as u64,
                prefix_hex: hex::encode(&bytes[..32]),
                first_block: 0,
            },
        );
    }
    Ok(anchors)
}

fn query_first_block_via_debugfs(store_dev: &Path, ext4_path: &str) -> Result<u64> {
    // Use `bmap <path> 0` (logical data block 0) rather than `blocks <path>`,
    // because `blocks` prints ext4 extent-tree index blocks first whenever a
    // file spans >4 extents.
    let out = Command::new("/usr/bin/debugfs")
        .args(["-R", &format!("bmap {ext4_path} 0")])
        .arg(store_dev)
        .output()
        .context("running /usr/bin/debugfs bmap")?;
    ensure!(
        out.status.success(),
        "debugfs bmap failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first = stdout
        .split_whitespace()
        .next()
        .with_context(|| format!("debugfs bmap returned empty output for {ext4_path}"))?;
    let blk: u64 = first
        .parse()
        .with_context(|| format!("invalid block number '{first}' from debugfs bmap"))?;
    ensure!(blk > 0, "expected positive physical block number, got 0");
    Ok(blk)
}

pub(crate) async fn ingest_dir_to_repo(
    repo: &Arc<Repository<Sha256HashValue>>,
    dir: &Path,
) -> Result<Sha256HashValue> {
    let dirfd = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {} for composefs ingestion", dir.display()))?;
    let fs = read_filesystem_filtered(
        dirfd,
        PathBuf::from("."),
        Some(Arc::clone(repo)),
        |name: &OsStr| !name.as_bytes().starts_with(b"trusted.overlay."),
    )
    .await
    .with_context(|| format!("reading filesystem tree {}", dir.display()))?;

    let validated = ValidatedFileSystem::new(fs).context("validating composefs tree")?;
    let erofs = mkfs_erofs(&validated);
    let id = repo
        .write_image(None, &erofs)
        .with_context(|| format!("writing composefs EROFS image for {}", dir.display()))?;
    Ok(id)
}

pub(crate) fn normalize_dir_modes_0755(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        for entry in fs::read_dir(path)? {
            normalize_dir_modes_0755(&entry?.path())?;
        }
    }
    Ok(())
}

pub(crate) fn normalize_epoch0_tree(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("lstat {} for epoch-0 normalization", path.display()))?;
    if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
        for entry in fs::read_dir(path)? {
            normalize_epoch0_tree(&entry?.path())?;
        }
    }
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ts = Timestamps {
        last_access: zero,
        last_modification: zero,
    };
    utimensat(CWD, path, &ts, AtFlags::SYMLINK_NOFOLLOW)
        .with_context(|| format!("utimensat epoch-0 on {}", path.display()))?;
    Ok(())
}

pub(crate) fn ensure_unpacked_rust_toolchain(
    rust_toolchain: &str,
    dist_dir: &Path,
    tc_dir: &Path,
    unpack_dir: &Path,
) -> Result<()> {
    let cargo_bin = tc_dir.join("bin/cargo");
    let rustc_bin = tc_dir.join("bin/rustc");
    if cargo_bin.is_file() && rustc_bin.is_file() {
        return Ok(());
    }
    let _ = fs::remove_dir_all(tc_dir);
    let _ = fs::remove_dir_all(unpack_dir);
    fs::create_dir_all(tc_dir)?;
    fs::create_dir_all(unpack_dir)?;

    for comp in ["rustc", "cargo", "rust-std"] {
        let tar_name = format!("{comp}-{rust_toolchain}-x86_64-unknown-linux-gnu.tar.xz");
        let tar_path = dist_dir.join(&tar_name);
        let out = Command::new("/usr/bin/tar")
            .args(["-xJf"])
            .arg(&tar_path)
            .arg("-C")
            .arg(unpack_dir)
            .output()
            .with_context(|| format!("unpacking {}", tar_path.display()))?;
        ensure!(
            out.status.success(),
            "tar -xJf {} failed: {}",
            tar_path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        let subdir = unpack_dir.join(format!("{comp}-{rust_toolchain}-x86_64-unknown-linux-gnu"));
        let inst = Command::new("/usr/bin/sh")
            .arg(subdir.join("install.sh"))
            .arg(format!("--prefix={}", tc_dir.display()))
            .arg("--disable-ldconfig")
            .output()
            .with_context(|| format!("installing {comp}"))?;
        ensure!(
            inst.status.success(),
            "install.sh for {comp} failed: {}",
            String::from_utf8_lossy(&inst.stderr)
        );
    }
    let _ = fs::remove_dir_all(unpack_dir);
    Ok(())
}

/// Unified cold + warm `base` assembly & trusted-binary installation routine
/// (`M2_SPEC.md` §4.1):
/// 1. Install locked Arch packages,
/// 2. Run `finalize_arch_base` FIRST over the pure Arch rootfs (vendor-units
///    baseline, `/usr/local/lib/systemd/*` absence, zero reserved binaries,
///    `/usr/share/loam/vendor-units-names.json`, retained PAM closure),
/// 3. Compile `loam-switch` and `loam-generator` inside target `base` chroot
///    with deterministic flags and verify full ELF/ldd/VERNEED ABI on both,
/// 4. Install trusted binaries + static recovery/boot-verify units into `usr/`,
/// 5. Normalize all `usr/` timestamps to epoch-0 (`I1`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_and_finalize_base_usr(
    base_root: &Path,
    in_dir: &Path,
    cargo_home_ro: &Path,
    work: &Path,
    expected_kernel_release: &str,
    rust_toolchain: &str,
    keyring_filename: &str,
    packages: &[LockedPkgSpec],
    zfs_version: &str,
    zfs_tarball_filename: &str,
    zfs_build_packages: &[LockedPkgSpec],
    vendor_baseline: &VendorUnitsBaseline,
    pacman_invocations: &mut u64,
    cargo_invocations: &mut u64,
) -> Result<AgentFinalizeSummary> {
    install_locked_base(
        base_root,
        &in_dir.join("locked-arch"),
        packages,
        keyring_filename,
        pacman_invocations,
    )?;
    // Build & install OpenZFS BEFORE finalization so every vendor unit,
    // generator, library, and feature manifest is audited in one pass (M3 §3.2).
    let zfs_outcome = build_and_install_openzfs_into_base(
        base_root,
        in_dir,
        work,
        expected_kernel_release,
        keyring_filename,
        zfs_version,
        zfs_tarball_filename,
        zfs_build_packages,
        pacman_invocations,
    )?;
    let finalize = finalize_arch_base(
        base_root,
        expected_kernel_release,
        &zfs_outcome.openzfs_version,
        zfs_outcome.zfs_features_count,
        vendor_baseline,
    )?;

    let tc_dir = work.join("toolchain");
    let unpack_dir = work.join("tc-unpack");
    ensure_unpacked_rust_toolchain(
        rust_toolchain,
        &in_dir.join("locked-rustup"),
        &tc_dir,
        &unpack_dir,
    )?;

    let ch_dir = work.join("base-cargo-home");
    let target_dir = work.join("target-base-bins");
    let _ = fs::remove_dir_all(&ch_dir);
    let _ = fs::remove_dir_all(&target_dir);
    fs::create_dir_all(ch_dir.join("registry/src"))?;
    fs::create_dir_all(ch_dir.join("registry/cache"))?;
    fs::create_dir_all(&target_dir)?;
    copy_tree(
        &cargo_home_ro.join("registry/index"),
        &ch_dir.join("registry/index"),
    )
    .context("staging writable cargo registry index for trusted base binaries")?;

    let mnt_base = base_root.join("mnt/loam-build");
    let cache_reg = cargo_home_ro.join("registry/cache");
    let ws_src = in_dir.join("workspace");
    let sub_mounts = [
        ("tc", tc_dir.as_path(), true),
        ("cargo-home", ch_dir.as_path(), false),
        ("cargo-home/registry/cache", cache_reg.as_path(), true),
        ("src", ws_src.as_path(), true),
        ("target", target_dir.as_path(), false),
    ];
    let build_res = run_chroot_cargo_build_packages(
        base_root,
        &mnt_base,
        &sub_mounts,
        &["loam-switch", "loam-generator", "loam-boot"],
        &[
            "/mnt/loam-build/target/release/loam-switch",
            "/mnt/loam-build/target/release/loam-generator",
            "/mnt/loam-build/target/release/loam-boot",
        ],
        cargo_invocations,
    );
    let _ = fs::remove_dir_all(&mnt_base);
    build_res?;

    install_trusted_base_binaries_and_units(base_root, &target_dir)?;
    let _ = fs::remove_dir_all(&ch_dir);
    let _ = fs::remove_dir_all(&target_dir);

    // Normalize all finalized base/usr timestamps to epoch-0 so wall-clock
    // build times never leak into base.erofs_verity_digest (I1).
    normalize_epoch0_tree(&base_root.join("usr"))?;
    Ok(finalize)
}

fn install_trusted_base_binaries_and_units(base_root: &Path, target_dir: &Path) -> Result<()> {
    let switch_src = target_dir.join("release/loam-switch");
    let gen_src = target_dir.join("release/loam-generator");
    let boot_src = target_dir.join("release/loam-boot");
    ensure!(switch_src.is_file(), "built loam-switch missing");
    ensure!(gen_src.is_file(), "built loam-generator missing");
    ensure!(boot_src.is_file(), "built loam-boot missing");

    let switch_dst = base_root.join("usr/bin/loam-switch");
    fs::copy(&switch_src, &switch_dst).context("installing /usr/bin/loam-switch")?;
    fs::set_permissions(&switch_dst, fs::Permissions::from_mode(0o755))?;

    let boot_dst = base_root.join("usr/bin/loam-boot");
    fs::copy(&boot_src, &boot_dst).context("installing /usr/bin/loam-boot")?;
    fs::set_permissions(&boot_dst, fs::Permissions::from_mode(0o755))?;

    let gen_dir = base_root.join("usr/lib/systemd/system-generators");
    fs::create_dir_all(&gen_dir)?;
    fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o755))?;
    let gen_dst = gen_dir.join("loam-generator");
    fs::copy(&gen_src, &gen_dst)
        .context("installing /usr/lib/systemd/system-generators/loam-generator")?;
    fs::set_permissions(&gen_dst, fs::Permissions::from_mode(0o755))?;

    let sys_dir = base_root.join("usr/lib/systemd/system");
    for (name, body) in STATIC_TRUSTED_BASE_UNIT_TEXTS {
        let dst = sys_dir.join(name);
        fs::write(&dst, body.as_bytes()).with_context(|| format!("installing {name}"))?;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))?;
    }

    for (wants_dir, link_name, target) in [
        (
            "multi-user.target.requires",
            "loam-boot-verify.service",
            "../loam-boot-verify.service",
        ),
        (
            "multi-user.target.wants",
            "loam-boot-settle.service",
            "../loam-boot-settle.service",
        ),
        (
            "sysinit.target.wants",
            "loam-trial-watchdog.timer",
            "../loam-trial-watchdog.timer",
        ),
    ] {
        let dir = sys_dir.join(wants_dir);
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        symlink(target, dir.join(link_name))
            .with_context(|| format!("wiring {wants_dir}/{link_name} -> {target}"))?;
    }
    Ok(())
}

fn build_and_verify_m1_probe_in_base(
    rust_toolchain: &str,
    in_dir: &Path,
    cargo_home_ro: &Path,
    base_root: &Path,
    work: &Path,
    cargo_invocations: &mut u64,
) -> Result<(PathBuf, String, Vec<String>, usize)> {
    let tc_dir = work.join("toolchain");
    let unpack_dir = work.join("tc-unpack");
    ensure_unpacked_rust_toolchain(
        rust_toolchain,
        &in_dir.join("locked-rustup"),
        &tc_dir,
        &unpack_dir,
    )?;

    let ch_dir = work.join("cargo-home");
    let target_dir = work.join("target-apps");
    fs::create_dir_all(ch_dir.join("registry/src"))?;
    fs::create_dir_all(ch_dir.join("registry/cache"))?;
    fs::create_dir_all(&target_dir)?;
    copy_tree(
        &cargo_home_ro.join("registry/index"),
        &ch_dir.join("registry/index"),
    )
    .context("staging writable cargo registry index")?;

    let mnt_base = base_root.join("mnt/loam-build");
    let cache_reg = cargo_home_ro.join("registry/cache");
    let ws_src = in_dir.join("workspace");
    let sub_mounts = [
        ("tc", tc_dir.as_path(), true),
        ("cargo-home", ch_dir.as_path(), false),
        ("cargo-home/registry/cache", cache_reg.as_path(), true),
        ("src", ws_src.as_path(), true),
        ("target", target_dir.as_path(), false),
    ];
    let res = run_chroot_cargo_build(base_root, &mnt_base, &sub_mounts, cargo_invocations);
    let _ = fs::remove_dir_all(&mnt_base);
    let (interp, needed, verneed_count) = res?;

    let bin = target_dir.join("release/m1-probe-svc");
    ensure!(
        bin.is_file(),
        "built m1-probe-svc missing at {}",
        bin.display()
    );
    Ok((bin, interp, needed, verneed_count))
}

pub(crate) fn run_chroot_cargo_build(
    base_root: &Path,
    mnt_base: &Path,
    sub_mounts: &[(&str, &Path, bool)],
    cargo_invocations: &mut u64,
) -> Result<(String, Vec<String>, usize)> {
    let mut results = run_chroot_cargo_build_packages(
        base_root,
        mnt_base,
        sub_mounts,
        &["m1-probe-svc"],
        &["/mnt/loam-build/target/release/m1-probe-svc"],
        cargo_invocations,
    )?;
    results.pop().context("missing ABI result for m1-probe-svc")
}

pub(crate) fn run_chroot_cargo_build_packages(
    base_root: &Path,
    mnt_base: &Path,
    sub_mounts: &[(&str, &Path, bool)],
    packages: &[&str],
    verify_bins: &[&str],
    cargo_invocations: &mut u64,
) -> Result<Vec<(String, Vec<String>, usize)>> {
    let mut mounted: Vec<PathBuf> = Vec::new();
    let mount_res: Result<()> = (|| {
        for (src, rel, fstype, flags) in [
            (
                "proc",
                "proc",
                "proc",
                MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NODEV,
            ),
            (
                "tmpfs",
                "tmp",
                "tmpfs",
                MountFlags::NOSUID | MountFlags::NODEV,
            ),
        ] {
            let dst = base_root.join(rel);
            fs::create_dir_all(&dst)?;
            mount(src, &dst, fstype, flags, None)?;
            mounted.push(dst);
        }
        let dev_dst = base_root.join("dev");
        fs::create_dir_all(&dev_dst)?;
        mount(
            "/dev",
            &dev_dst,
            "",
            MountFlags::BIND | MountFlags::REC,
            None,
        )?;
        mounted.push(dev_dst);

        for (name, src, ro) in sub_mounts {
            let dst = mnt_base.join(name);
            fs::create_dir_all(&dst)?;
            mount(*src, &dst, "", MountFlags::BIND, None)
                .with_context(|| format!("bind-mounting {} -> {}", src.display(), dst.display()))?;
            if *ro {
                let _ = mount_remount(&dst, MountFlags::BIND | MountFlags::RDONLY, c"");
            }
            mounted.push(dst);
        }
        Ok(())
    })();

    let build_res = mount_res.and_then(|()| {
        *cargo_invocations += 1;
        let mut cmd = Command::new("/usr/bin/chroot");
        cmd.arg(base_root).args([
            "/usr/bin/env",
            "-i",
            "PATH=/mnt/loam-build/tc/bin:/usr/bin",
            "CARGO_HOME=/mnt/loam-build/cargo-home",
            "CARGO_TARGET_DIR=/mnt/loam-build/target",
            "CARGO_INCREMENTAL=0",
            "OPENSSL_NO_VENDOR=1",
            "OPENSSL_DIR=/usr",
            &format!("RUSTFLAGS={DETERMINISTIC_CARGO_RUSTFLAGS}"),
            "TMPDIR=/tmp",
            "/mnt/loam-build/tc/bin/cargo",
            "build",
            "--release",
            "--locked",
            "--frozen",
            "--offline",
            "--manifest-path",
            "/mnt/loam-build/src/Cargo.toml",
        ]);
        for pkg in packages {
            cmd.args(["-p", pkg]);
        }
        let out = cmd
            .output()
            .with_context(|| format!("running chroot cargo build for {:?}", packages))?;
        ensure!(
            out.status.success(),
            "chroot cargo build for {:?} failed ({}):\nstdout: {}\nstderr: {}",
            packages,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let mut abi_results = Vec::with_capacity(verify_bins.len());
        for bin in verify_bins {
            abi_results.push(verify_elf_abi_in_base(base_root, bin)?);
        }
        Ok(abi_results)
    });

    for dst in mounted.into_iter().rev() {
        let _ = unmount(&dst, UnmountFlags::DETACH);
    }
    build_res
}
