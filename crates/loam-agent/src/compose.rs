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
use loam_core::units_manifest::{
    STATIC_BOOT_VERIFY_SERVICE_TEXT, STATIC_REVERT_ESCALATE_SERVICE_TEXT,
    STATIC_REVERT_SERVICE_TEXT,
};
use loam_core::vendor_units::VendorUnitsBaseline;
use rustix::fs::{AtFlags, CWD, Mode, OFlags, Timespec, Timestamps, openat, utimensat};
use rustix::mount::{MountFlags, UnmountFlags, mount, mount_remount, unmount};
use serde::{Deserialize, Serialize};

use crate::finalize::{copy_tree, finalize_arch_base};
use crate::pacman::install_locked_base;

const DETERMINISTIC_CARGO_RUSTFLAGS: &str = "--remap-path-prefix=/mnt/loam-build/src=/loam-src --remap-path-prefix=/mnt/loam-build/cargo-home=/loam-cargo";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildStep2Request {
    pub target: String,
    pub expected_kernel_release: String,
    pub keyring_filename: String,
    pub packages: Vec<LockedPkgSpec>,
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

    let work = Path::new("/tmp/loam-work");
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
    let finalize = finalize_arch_base(base_root, expected_kernel_release, vendor_baseline)?;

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
        &["loam-switch", "loam-generator"],
        &[
            "/mnt/loam-build/target/release/loam-switch",
            "/mnt/loam-build/target/release/loam-generator",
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
    ensure!(switch_src.is_file(), "built loam-switch missing");
    ensure!(gen_src.is_file(), "built loam-generator missing");

    let switch_dst = base_root.join("usr/bin/loam-switch");
    fs::copy(&switch_src, &switch_dst).context("installing /usr/bin/loam-switch")?;
    fs::set_permissions(&switch_dst, fs::Permissions::from_mode(0o755))?;

    let gen_dir = base_root.join("usr/lib/systemd/system-generators");
    fs::create_dir_all(&gen_dir)?;
    fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o755))?;
    let gen_dst = gen_dir.join("loam-generator");
    fs::copy(&gen_src, &gen_dst)
        .context("installing /usr/lib/systemd/system-generators/loam-generator")?;
    fs::set_permissions(&gen_dst, fs::Permissions::from_mode(0o755))?;

    let sys_dir = base_root.join("usr/lib/systemd/system");
    for (name, body) in [
        ("loam-revert@.service", STATIC_REVERT_SERVICE_TEXT),
        (
            "loam-revert-escalate@.service",
            STATIC_REVERT_ESCALATE_SERVICE_TEXT,
        ),
        ("loam-boot-verify.service", STATIC_BOOT_VERIFY_SERVICE_TEXT),
    ] {
        let dst = sys_dir.join(name);
        fs::write(&dst, body.as_bytes()).with_context(|| format!("installing {name}"))?;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))?;
    }

    let req_dir = sys_dir.join("multi-user.target.requires");
    fs::create_dir_all(&req_dir)?;
    fs::set_permissions(&req_dir, fs::Permissions::from_mode(0o755))?;
    symlink(
        "../loam-boot-verify.service",
        req_dir.join("loam-boot-verify.service"),
    )
    .context("wiring multi-user.target.requires/loam-boot-verify.service")?;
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

/// Validates ELF64 x86_64 architecture, PT_INTERP, zero `/nix/store`,
/// dynamic loader resolution (`ldd -r` checking all relocations & symbols),
/// and explicit `.gnu.version_r` (`VERNEED`) against target library `VERDEF`.
pub(crate) fn verify_elf_abi_in_base(
    base_root: &Path,
    guest_bin_path: &str,
) -> Result<(String, Vec<String>, usize)> {
    let out = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/readelf", "-h", "-l", "-d", "-V", guest_bin_path])
        .output()
        .context("running chroot readelf on m1-probe-svc")?;
    ensure!(
        out.status.success(),
        "readelf failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    ensure!(
        !stdout.contains("/nix/store"),
        "built m1-probe-svc contains /nix/store reference"
    );
    ensure!(
        stdout.contains("Class:") && stdout.contains("ELF64"),
        "binary is not ELF64"
    );
    ensure!(
        stdout.contains("2's complement, little endian"),
        "binary is not little-endian ELF"
    );
    ensure!(
        stdout.contains("Advanced Micro Devices X86-64"),
        "binary is not x86_64 ELF"
    );

    let mut interp = None;
    let mut needed = Vec::new();
    for line in stdout.lines() {
        if let Some(rest) = line.split("Requesting program interpreter: ").nth(1) {
            interp = Some(rest.trim_end_matches(']').trim().to_string());
        }
        if line.contains("(NEEDED)")
            && let Some(start) = line.find('[')
            && let Some(end) = line.rfind(']')
        {
            let lib = &line[start + 1..end];
            ensure!(
                !lib.contains('/'),
                "DT_NEEDED must be a bare soname without '/': '{lib}'"
            );
            needed.push(lib.to_string());
        }
        ensure!(
            !line.contains("(RPATH)") && !line.contains("(RUNPATH)"),
            "unexpected RPATH/RUNPATH in app binary: {line}"
        );
    }
    let interp = interp.context("missing PT_INTERP on m1-probe-svc")?;
    ensure!(
        interp == "/lib64/ld-linux-x86-64.so.2",
        "unexpected PT_INTERP '{interp}'"
    );

    verify_elf_ldd_in_base(base_root, guest_bin_path, &needed)?;
    let verneed_count = verify_elf_verneed_in_base(base_root, &stdout)?;
    Ok((interp, needed, verneed_count))
}

fn verify_elf_ldd_in_base(base_root: &Path, guest_bin_path: &str, needed: &[String]) -> Result<()> {
    let ldd = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/ldd", "-r", guest_bin_path])
        .output()
        .context("running chroot ldd -r on m1-probe-svc")?;
    let ldd_out = String::from_utf8_lossy(&ldd.stdout);
    let ldd_err = String::from_utf8_lossy(&ldd.stderr);
    ensure!(
        ldd.status.success()
            && !ldd_out.contains("not found")
            && !ldd_out.contains("undefined symbol")
            && !ldd_err.contains("undefined symbol")
            && !ldd_err.contains("not found"),
        "ldd -r ABI check failed ({}):\nstdout: {ldd_out}\nstderr: {ldd_err}",
        ldd.status
    );
    let mut resolved_guest_paths = Vec::new();
    let mut seen_ldd_names = BTreeSet::new();
    for line in ldd_out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Only skip the exact unmapped kernel vDSO entry (never a mapped `=>` dependency).
        if !trimmed.contains(" => ")
            && let Some(lhs) = strip_ldd_addr_suffix(trimmed)
            && lhs == "linux-vdso.so.1"
        {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once(" => ") {
            let soname = lhs.trim();
            let resolved = strip_ldd_addr_suffix(rhs.trim())
                .with_context(|| format!("unexpected ldd mapping format: '{trimmed}'"))?;
            ensure!(
                resolved.starts_with('/'),
                "ldd entry '{trimmed}' did not resolve to an absolute library path"
            );
            seen_ldd_names.insert(soname.to_string());
            if let Some(base_name) = soname.rsplit('/').next() {
                seen_ldd_names.insert(base_name.to_string());
            }
            resolved_guest_paths.push(resolved.to_string());
        } else {
            let direct = strip_ldd_addr_suffix(trimmed)
                .with_context(|| format!("unexpected unresolved ldd line: '{trimmed}'"))?;
            ensure!(
                direct.starts_with('/'),
                "unexpected non-absolute ldd line: '{trimmed}'"
            );
            if let Some(fname) = direct.rsplit('/').next() {
                seen_ldd_names.insert(fname.to_string());
            }
            resolved_guest_paths.push(direct.to_string());
        }
    }
    for req in needed {
        ensure!(
            seen_ldd_names.contains(req),
            "DT_NEEDED '{req}' was not accounted for in ldd output"
        );
    }
    ensure!(
        !resolved_guest_paths.is_empty(),
        "ldd reported zero resolved libraries"
    );
    let rp = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/realpath", "-e", "--"])
        .args(&resolved_guest_paths)
        .output()
        .context("resolving ldd library paths inside base_root")?;
    ensure!(
        rp.status.success(),
        "chroot realpath -e failed for ldd libraries ({}): {}",
        rp.status,
        String::from_utf8_lossy(&rp.stderr)
    );
    for resolved in String::from_utf8_lossy(&rp.stdout).lines() {
        ensure!(
            resolved.starts_with("/usr/lib/"),
            "ldd resolved library outside /usr/lib/: '{resolved}'"
        );
    }
    Ok(())
}

/// Strips the trailing ` (0x<hex>)` load-address suffix from an `ldd` field
/// without truncating paths that contain spaces.
fn strip_ldd_addr_suffix(field: &str) -> Option<&str> {
    let without_paren = field.strip_suffix(')')?;
    let (head, addr) = without_paren.rsplit_once(" (0x")?;
    if !addr.is_empty() && addr.bytes().all(|b| b.is_ascii_hexdigit()) && !head.is_empty() {
        Some(head)
    } else {
        None
    }
}

pub(crate) fn verify_elf_verneed_in_base(base_root: &Path, readelf_out: &str) -> Result<usize> {
    let verneeds = parse_readelf_verneed(readelf_out);
    ensure!(
        !verneeds.is_empty(),
        "expected non-empty ELF VERNEED entries on dynamically linked binary"
    );
    for (lib, ver) in &verneeds {
        let lib_guest = format!("/usr/lib/{lib}");
        let v_out = Command::new("/usr/bin/chroot")
            .arg(base_root)
            .args(["/usr/bin/readelf", "-V", &lib_guest])
            .output()
            .with_context(|| format!("running readelf -V on {lib_guest}"))?;
        ensure!(
            v_out.status.success(),
            "readelf -V {lib_guest} failed: {}",
            String::from_utf8_lossy(&v_out.stderr)
        );
        let lib_verdefs = parse_readelf_verdef(&String::from_utf8_lossy(&v_out.stdout));
        ensure!(
            lib_verdefs.contains(ver),
            "target base library {lib_guest} lacks required ELF symbol version '{ver}'"
        );
    }
    Ok(verneeds.len())
}

fn parse_readelf_verneed(readelf_v: &str) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let mut in_verneed = false;
    let mut current_file: Option<String> = None;
    for line in readelf_v.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Version needs section") {
            in_verneed = true;
            current_file = None;
            continue;
        }
        if trimmed.starts_with("Version ") && !trimmed.starts_with("Version needs section") {
            in_verneed = false;
            continue;
        }
        if !in_verneed {
            continue;
        }
        if let Some(rest) = trimmed.split("File: ").nth(1) {
            current_file = Some(rest.split_whitespace().next().unwrap_or("").to_string());
        } else if let Some(rest) = trimmed.split("Name: ").nth(1)
            && let Some(file) = &current_file
        {
            let ver = rest.split_whitespace().next().unwrap_or("");
            if !ver.is_empty() {
                out.insert((file.clone(), ver.to_string()));
            }
        }
    }
    out
}

fn parse_readelf_verdef(readelf_v: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_verdef = false;
    for line in readelf_v.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Version definition section") {
            in_verdef = true;
            continue;
        }
        if trimmed.starts_with("Version ") && !trimmed.starts_with("Version definition section") {
            in_verdef = false;
            continue;
        }
        if !in_verdef {
            continue;
        }
        if let Some(rest) = trimmed.split("Name: ").nth(1) {
            let ver = rest.split_whitespace().next().unwrap_or("");
            if !ver.is_empty() {
                out.insert(ver.to_string());
            }
        }
    }
    out
}
