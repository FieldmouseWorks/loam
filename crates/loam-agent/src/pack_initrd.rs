//! Per-image executable, kernel-module, non-ELF runtime data, and ELF dynamic
//! library closure packing directly from a verified `base` EROFS mount
//! (`M3_SPEC.md` §5.3 & `M3-E1(a)`).

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::mount::{MountOptions, mount_at};
use composefs::repository::Repository;
use loam_core::cpio::CpioBuilder;
use loam_core::rpc::{AgentPayload, encode_base64};
use loam_core::seed::{sha256_hex, strip_digest_prefix};
use loam_core::systemd::resolve_modules_dep_order;
use loam_core::zfs_compat::ZFS_FEATURES_USR_REL;
use rustix::fs::CWD;
use rustix::mount::{UnmountFlags, unmount};

const OUT_MNT: &str = "/mnt/out";
const BASE_VIEW_MNT: &str = "/mnt/view/pack-base";

const PRODUCTION_EXECUTABLES: &[&str] = &[
    "/usr/bin/zpool",
    "/usr/bin/zfs",
    "/usr/bin/mdadm",
    "/usr/lib/udev/zvol_id",
];

const PRODUCTION_ROOT_MODULES: &[&str] = &[
    "virtio_blk",
    "virtio_scsi",
    "sd_mod",
    "nvme",
    "vfat",
    "nls_iso8859-1",
    "nls_utf8",
    "ext4",
    "erofs",
    "overlay",
    "md-mod",
    "raid1",
    "zfs",
    "i6300esb",
    "iTCO_wdt",
    "softdog",
    "ramoops",
];

const RESCUE_EXECUTABLES: &[&str] = &[
    "/usr/bin/loam-boot",
    "/usr/bin/bash",
    "/usr/bin/sh",
    "/usr/bin/ls",
    "/usr/bin/cat",
    "/usr/bin/cp",
    "/usr/bin/mv",
    "/usr/bin/rm",
    "/usr/bin/mkdir",
    "/usr/bin/sync",
    "/usr/bin/sleep",
    "/usr/bin/env",
    "/usr/bin/stat",
    "/usr/bin/chmod",
    "/usr/bin/chown",
    "/usr/bin/ln",
    "/usr/bin/readlink",
    "/usr/bin/head",
    "/usr/bin/tail",
    "/usr/bin/sha256sum",
    "/usr/bin/dd",
    "/usr/bin/echo",
    "/usr/bin/true",
    "/usr/bin/false",
    "/usr/bin/id",
    "/usr/bin/uname",
    "/usr/bin/zpool",
    "/usr/bin/zfs",
    "/usr/lib/udev/zvol_id",
    "/usr/bin/mdadm",
    "/usr/bin/mkfs.ext4",
    "/usr/bin/mke2fs",
    "/usr/bin/e2fsck",
    "/usr/bin/fsck.vfat",
    "/usr/bin/sgdisk",
    "/usr/bin/grub-install",
    "/usr/bin/grub-mkimage",
    "/usr/bin/grub-bios-setup",
    "/usr/bin/grub-probe",
    "/usr/bin/grub-editenv",
    "/usr/bin/grub-mkrelpath",
    "/usr/bin/mount",
    "/usr/bin/umount",
    "/usr/bin/blkid",
];

const INSTALLER_EXTRA_EXECUTABLES: &[&str] = &[
    "/usr/bin/mkfs.vfat",
    "/usr/bin/ssh-keygen",
    "/usr/bin/pacman",
    "/usr/bin/chroot",
    "/usr/bin/readelf",
    "/usr/bin/depmod",
    "/usr/bin/modinfo",
    "/usr/bin/zstd",
    "/usr/bin/tar",
    "/usr/bin/blockdev",
];

const INSTALLER_ROOT_MODULES: &[&str] = &[
    "virtio_blk",
    "virtio_scsi",
    "sd_mod",
    "nvme",
    "vfat",
    "nls_iso8859-1",
    "nls_utf8",
    "ext4",
    "erofs",
    "overlay",
    "md-mod",
    "raid1",
    "zfs",
    "9p",
    "9pnet_virtio",
];

const GRUB_AND_ZFS_DATA_DIRS: &[&str] = &[
    "usr/lib/grub/i386-pc",
    "usr/lib/grub/x86_64-efi",
    "usr/share/grub",
    "usr/share/zfs/compatibility.d",
];

/// Mounts the verified `base` EROFS image read-only (`require_verity` already
/// enforced on `repo`), packs all three per-image closures (`production`,
/// `rescue`, `installer`) plus `vmlinuz`, writes them to `/mnt/out/`, and
/// returns their exact SHA-256 digests and `zfs-features.json`.
pub(crate) fn handle_pack_boot_closures(
    repo: &Repository<Sha256HashValue>,
    in_dir: &Path,
    base_erofs_verity_digest: &str,
    expected_kernel_release: &str,
    include_rescue_9p: bool,
) -> Result<AgentPayload> {
    let out_dir = Path::new(OUT_MNT);
    ensure!(
        out_dir.is_dir(),
        "output 9p share {OUT_MNT} is not mounted; start warm appliance with out_dir"
    );
    let staged_init_src = in_dir.join("guest-bins/loam-init");
    let staged_agent_src = in_dir.join("guest-bins/loam-agent");
    ensure!(
        staged_init_src.is_file() && staged_agent_src.is_file(),
        "missing staged guest overlay binaries in {}/guest-bins/{{loam-init,loam-agent}}",
        in_dir.display()
    );

    let result = with_mounted_base_chroot(repo, base_erofs_verity_digest, |chroot_root| {
        let overlay_dir = chroot_root.join("run/loam-pack-overlay");
        fs::create_dir_all(&overlay_dir)?;
        for (src, name) in [
            (&staged_init_src, "loam-init"),
            (&staged_agent_src, "loam-agent"),
        ] {
            let dst = overlay_dir.join(name);
            fs::copy(src, &dst)
                .with_context(|| format!("staging overlay ELF {} into chroot", src.display()))?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
        }
        let overlay_init = "/run/loam-pack-overlay/loam-init";
        let overlay_agent = "/run/loam-pack-overlay/loam-agent";

        let vmlinuz_path = chroot_root
            .join("usr/lib/modules")
            .join(expected_kernel_release)
            .join("vmlinuz");
        let vmlinuz_bytes = fs::read(&vmlinuz_path)
            .with_context(|| format!("reading verified vmlinuz {}", vmlinuz_path.display()))?;
        let vmlinuz_sha256 = sha256_hex(&vmlinuz_bytes);
        fs::write(out_dir.join("vmlinuz"), &vmlinuz_bytes).context("writing /mnt/out/vmlinuz")?;

        let zfs_features_path = chroot_root.join("usr").join(ZFS_FEATURES_USR_REL);
        let zfs_features_bytes = fs::read(&zfs_features_path)
            .with_context(|| format!("reading {}", zfs_features_path.display()))?;

        // 1. Production initrd base closure (includes exact loam-init ELF DT_NEEDED closure).
        let (prod_cpio, prod_mods, prod_bins) = pack_profile_closure(
            chroot_root,
            expected_kernel_release,
            PRODUCTION_EXECUTABLES,
            &[overlay_init],
            PRODUCTION_ROOT_MODULES,
            &[],
            &[],
        )
        .context("packing production initrd closure")?;
        let production_closure_sha256 = sha256_hex(&prod_cpio);
        fs::write(out_dir.join("production-closure.cpio"), &prod_cpio)
            .context("writing production-closure.cpio")?;

        // 2. Independent Rescue initrd base closure (includes exact loam-init ELF DT_NEEDED closure).
        let mut rescue_mods_req: Vec<&str> = PRODUCTION_ROOT_MODULES.to_vec();
        if include_rescue_9p {
            rescue_mods_req.extend(["9p", "9pnet_virtio"]);
        }
        let (rescue_cpio, rescue_mods, rescue_bins) = pack_profile_closure(
            chroot_root,
            expected_kernel_release,
            RESCUE_EXECUTABLES,
            &[overlay_init],
            &rescue_mods_req,
            GRUB_AND_ZFS_DATA_DIRS,
            &[&format!("usr/{ZFS_FEATURES_USR_REL}")],
        )
        .context("packing rescue initrd closure")?;
        let rescue_closure_sha256 = sha256_hex(&rescue_cpio);
        fs::write(out_dir.join("rescue-closure.cpio"), &rescue_cpio)
            .context("writing rescue-closure.cpio")?;

        // 3. Disposable Installer initrd base closure (includes exact loam-init + loam-agent closures).
        let mut installer_exes: Vec<&str> = RESCUE_EXECUTABLES.to_vec();
        installer_exes.extend(INSTALLER_EXTRA_EXECUTABLES);
        let (inst_cpio, inst_mods, inst_bins) = pack_profile_closure(
            chroot_root,
            expected_kernel_release,
            &installer_exes,
            &[overlay_init, overlay_agent],
            INSTALLER_ROOT_MODULES,
            GRUB_AND_ZFS_DATA_DIRS,
            &[&format!("usr/{ZFS_FEATURES_USR_REL}")],
        )
        .context("packing installer initrd closure")?;
        let installer_closure_sha256 = sha256_hex(&inst_cpio);
        fs::write(out_dir.join("installer-closure.cpio"), &inst_cpio)
            .context("writing installer-closure.cpio")?;

        rustix::fs::sync();
        Ok(AgentPayload::BootClosuresPacked {
            vmlinuz_sha256,
            production_closure_sha256,
            rescue_closure_sha256,
            installer_closure_sha256,
            zfs_features_json_b64: encode_base64(&zfs_features_bytes),
            production_modules_count: prod_mods,
            rescue_modules_count: rescue_mods,
            installer_modules_count: inst_mods,
            elf_binaries_checked: prod_bins + rescue_bins + inst_bins,
        })
    })?;

    Ok(result)
}

/// Proves all three build-time per-image closure negatives fail closed with
/// exact dependency-isolated diagnostics (`M3_SPEC.md` §5.3 & `M3-E1(a)`):
/// 1. Isolated missing ELF shared library (`libzfs.so*` omitted while every
///    other `zpool` library is present),
/// 2. Isolated missing kernel module dependency (root `extra/zfs.ko.zst`
///    present on disk; both missing `modules.dep` entry AND missing dependency
///    `.ko.zst` file checked),
/// 3. Isolated missing GRUB platform directory (`usr/lib/grub/x86_64-efi`) AND
///    isolated missing OpenZFS compatibility dir (`usr/share/zfs/compatibility.d`).
pub(crate) fn handle_check_closure_negatives(
    repo: &Repository<Sha256HashValue>,
    base_erofs_verity_digest: &str,
    expected_kernel_release: &str,
) -> Result<AgentPayload> {
    with_mounted_base_chroot(repo, base_erofs_verity_digest, |chroot_root| {
        let mut details = Vec::new();

        // Negative 1: Isolated missing ELF shared library (all bash + zpool deps
        // present EXCEPT libzfs.so*).
        let neg1_root = PathBuf::from("/tmp/loam-closure-neg1");
        let _ = fs::remove_dir_all(&neg1_root);
        prepare_minimal_elf_negative_chroot(chroot_root, &neg1_root)?;
        let mut cpio_neg1 = CpioBuilder::default();
        let neg1_err = collect_elf_closure(&neg1_root, &["/usr/bin/zpool"], &[], &mut cpio_neg1)
            .expect_err("missing libzfs shared library must fail ELF closure verification");
        let neg1_text = format!("{neg1_err:#}");
        let missing_elf_lib_rejected =
            neg1_text.contains("libzfs.so") && neg1_text.contains("not found");
        details.push(format!("neg1_elf: {neg1_text}"));
        let _ = fs::remove_dir_all(&neg1_root);

        // Negative 2a & 2b: Root module `extra/zfs.ko.zst` IS present on disk;
        // ONLY its declared dependency `extra/missing_dep.ko.zst` is absent.
        let neg2_root = PathBuf::from("/tmp/loam-closure-neg2");
        let _ = fs::remove_dir_all(&neg2_root);
        let mod_dir = neg2_root
            .join("usr/lib/modules")
            .join(expected_kernel_release);
        fs::create_dir_all(mod_dir.join("extra"))?;
        fs::write(mod_dir.join("extra/zfs.ko.zst"), b"stub-root-module")?;
        fs::write(
            mod_dir.join("modules.dep"),
            "extra/zfs.ko.zst: extra/missing_dep.ko.zst\n",
        )?;
        fs::write(mod_dir.join("modules.builtin"), "")?;
        let mut cpio_neg2a = CpioBuilder::default();
        let neg2a_err = collect_kernel_modules(
            &neg2_root,
            expected_kernel_release,
            &["zfs"],
            &mut cpio_neg2a,
        )
        .expect_err("missing dependency entry in modules.dep must fail module closure");
        let neg2a_text = format!("{neg2a_err:#}");
        let neg2a_ok = neg2a_text.contains("extra/missing_dep.ko.zst")
            && neg2a_text.contains("missing from modules.dep");

        fs::write(
            mod_dir.join("modules.dep"),
            "extra/zfs.ko.zst: extra/missing_dep.ko.zst\nextra/missing_dep.ko.zst:\n",
        )?;
        let mut cpio_neg2b = CpioBuilder::default();
        let neg2b_err = collect_kernel_modules(
            &neg2_root,
            expected_kernel_release,
            &["zfs"],
            &mut cpio_neg2b,
        )
        .expect_err("missing dependency .ko.zst file must fail module closure");
        let neg2b_text = format!("{neg2b_err:#}");
        let neg2b_ok = neg2b_text.contains("missing resolved kernel module")
            && neg2b_text.contains("extra/missing_dep.ko.zst");
        let missing_module_dep_rejected = neg2a_ok && neg2b_ok;
        details.push(format!("neg2a_mod_dep: {neg2a_text}"));
        details.push(format!("neg2b_mod_file: {neg2b_text}"));
        let _ = fs::remove_dir_all(&neg2_root);

        // Negative 3a & 3b: Populate every required data dir EXCEPT one at a time.
        let neg3a_ok = check_isolated_missing_data_dir(
            Path::new("/tmp/loam-closure-neg3a"),
            "usr/share/zfs/compatibility.d",
            &mut details,
        )?;
        let neg3b_ok = check_isolated_missing_data_dir(
            Path::new("/tmp/loam-closure-neg3b"),
            "usr/lib/grub/x86_64-efi",
            &mut details,
        )?;
        let missing_data_asset_rejected = neg3a_ok && neg3b_ok;

        ensure!(
            missing_elf_lib_rejected && missing_module_dep_rejected && missing_data_asset_rejected,
            "one or more closure negatives failed to reject: {details:?}"
        );
        Ok(AgentPayload::ClosureNegativesChecked {
            missing_elf_lib_rejected,
            missing_module_dep_rejected,
            missing_data_asset_rejected,
            details,
        })
    })
}

fn check_isolated_missing_data_dir(
    root: &Path,
    omitted_dir: &str,
    details: &mut Vec<String>,
) -> Result<bool> {
    let _ = fs::remove_dir_all(root);
    for dir in GRUB_AND_ZFS_DATA_DIRS {
        if *dir == omitted_dir {
            continue;
        }
        let full = root.join(dir);
        fs::create_dir_all(&full)?;
        fs::write(full.join("stub-asset"), b"stub")?;
    }
    let mut cpio = CpioBuilder::default();
    let err = collect_data_dirs(root, GRUB_AND_ZFS_DATA_DIRS, &mut cpio)
        .expect_err("omitted required data directory must fail data closure");
    let text = format!("{err:#}");
    let matched = text.contains(omitted_dir) && text.contains("missing from base");
    details.push(format!("neg3_data({omitted_dir}): {text}"));
    let _ = fs::remove_dir_all(root);
    Ok(matched)
}

fn prepare_minimal_elf_negative_chroot(base_chroot: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst.join("usr/bin"))?;
    fs::create_dir_all(dst.join("usr/lib"))?;
    std::os::unix::fs::symlink("usr/bin", dst.join("bin"))?;
    std::os::unix::fs::symlink("usr/lib", dst.join("lib"))?;
    std::os::unix::fs::symlink("usr/lib", dst.join("lib64"))?;
    std::os::unix::fs::symlink("lib", dst.join("usr/lib64"))?;
    // Copy ldd, bash, zpool, and EVERY library of bash + zpool EXCEPT libzfs.so*.
    for rel in [
        "usr/bin/ldd",
        "usr/bin/bash",
        "usr/bin/zpool",
        "usr/lib/ld-linux-x86-64.so.2",
        "usr/lib/libc.so.6",
    ] {
        copy_with_symlinks(base_chroot, dst, rel)?;
    }
    for exe in ["/usr/bin/bash", "/usr/bin/zpool"] {
        let out = Command::new("/usr/bin/chroot")
            .arg(base_chroot)
            .args(["/usr/bin/ldd", exe])
            .output()
            .with_context(|| format!("running ldd on {exe} for negative chroot"))?;
        for lib in parse_ldd_resolved_paths(&String::from_utf8_lossy(&out.stdout))? {
            let rel = normalize_usr_lib_rel(&lib)?;
            let fname = rel.rsplit('/').next().unwrap_or(&rel);
            if !fname.starts_with("libzfs.so") {
                copy_with_symlinks(base_chroot, dst, &rel)?;
            }
        }
    }
    Ok(())
}

fn copy_with_symlinks(src_root: &Path, dst_root: &Path, rel: &str) -> Result<()> {
    let mut cur_rel = rel.to_string();
    for _ in 0..16 {
        let src = src_root.join(&cur_rel);
        let dst = dst_root.join(&cur_rel);
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p)?;
        }
        let meta = fs::symlink_metadata(&src)
            .with_context(|| format!("lstat {} for negative chroot", src.display()))?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&src)?;
            let target_str = target.to_string_lossy().into_owned();
            if fs::symlink_metadata(&dst).is_err() {
                std::os::unix::fs::symlink(&target, &dst)?;
            }
            cur_rel = resolve_rel_symlink(&cur_rel, &target_str)?;
        } else {
            if !dst.exists() {
                fs::copy(&src, &dst)?;
                fs::set_permissions(&dst, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
            }
            return Ok(());
        }
    }
    bail!("symlink loop copying '{rel}'");
}

fn with_mounted_base_chroot<T>(
    repo: &Repository<Sha256HashValue>,
    base_erofs_verity_digest: &str,
    f: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    repo.require_verity()?;
    let hex = strip_digest_prefix(base_erofs_verity_digest, "fsverity-sha256:")?;
    let digest = Sha256HashValue::from_hex(hex)
        .map_err(|e| anyhow::anyhow!("invalid base verity digest '{hex}': {e}"))?;

    let chroot_root = PathBuf::from(BASE_VIEW_MNT);
    let _ = unmount(chroot_root.join("usr"), UnmountFlags::DETACH);
    let _ = fs::remove_dir_all(&chroot_root);
    fs::create_dir_all(chroot_root.join("usr"))?;
    fs::create_dir_all(chroot_root.join("etc"))?;
    std::os::unix::fs::symlink("usr/bin", chroot_root.join("bin"))?;
    std::os::unix::fs::symlink("usr/bin", chroot_root.join("sbin"))?;
    std::os::unix::fs::symlink("usr/lib", chroot_root.join("lib"))?;
    std::os::unix::fs::symlink("usr/lib", chroot_root.join("lib64"))?;

    let mount_fd = repo
        .mount_digest(&digest, &MountOptions::default())
        .context("mounting verified base EROFS image for closure packing")?;
    mount_at(mount_fd, CWD, chroot_root.join("usr"))
        .context("attaching verified base EROFS at pack-base/usr")?;

    // Copy retained base ld.so.cache into pack-base/etc so chroot `ldd` resolves
    // using the target base's exact dynamic-linker cache.
    let retained_ld = chroot_root.join("usr/share/loam/vendor-etc/ld.so.cache");
    if retained_ld.is_file() {
        fs::copy(&retained_ld, chroot_root.join("etc/ld.so.cache"))
            .context("staging etc/ld.so.cache for closure packing")?;
    }

    let res = f(&chroot_root);
    let _ = unmount(chroot_root.join("usr"), UnmountFlags::DETACH);
    let _ = fs::remove_dir_all(&chroot_root);
    res
}

fn pack_profile_closure(
    chroot_root: &Path,
    expected_kernel_release: &str,
    executables: &[&str],
    overlay_elfs: &[&str],
    root_modules: &[&str],
    data_dirs: &[&str],
    extra_files: &[&str],
) -> Result<(Vec<u8>, usize, usize)> {
    let mut cpio = CpioBuilder::default();
    for dir in [
        "dev", "proc", "sys", "run", "mnt", "tmp", "root", "var", "var/tmp", "etc", "usr",
        "usr/bin", "usr/lib",
    ] {
        cpio.add_dir(dir, 0o755)?;
    }
    cpio.add_symlink("bin", "usr/bin")?;
    cpio.add_symlink("sbin", "usr/bin")?;
    cpio.add_symlink("lib", "usr/lib")?;
    cpio.add_symlink("lib64", "usr/lib")?;
    cpio.add_symlink("usr/lib64", "lib")?;
    cpio.add_symlink("usr/sbin", "bin")?;
    cpio.add_symlink("etc/mtab", "../proc/self/mounts")?;
    cpio.add_file(
        "etc/passwd",
        0o644,
        b"root:x:0:0:root:/root:/usr/bin/bash\n".to_vec(),
    )?;
    cpio.add_file("etc/group", 0o644, b"root:x:0:\n".to_vec())?;
    cpio.add_file(
        "etc/nsswitch.conf",
        0o644,
        b"passwd: files\ngroup: files\n".to_vec(),
    )?;

    let elf_count = collect_elf_closure(chroot_root, executables, overlay_elfs, &mut cpio)?;
    let mod_count = collect_kernel_modules(
        chroot_root,
        expected_kernel_release,
        root_modules,
        &mut cpio,
    )?;
    collect_data_dirs(chroot_root, data_dirs, &mut cpio)?;
    for rel in extra_files {
        pack_path_with_symlinks(chroot_root, rel, &mut cpio)?;
    }

    // Include retained ld.so.cache so packed tools resolve cleanly inside initrd.
    let ld_cache = chroot_root.join("usr/share/loam/vendor-etc/ld.so.cache");
    if ld_cache.is_file() {
        cpio.add_file("etc/ld.so.cache", 0o644, fs::read(&ld_cache)?)?;
    }
    Ok((cpio.build(), mod_count, elf_count))
}

fn collect_elf_closure(
    chroot_root: &Path,
    executables: &[&str],
    overlay_elfs: &[&str],
    cpio: &mut CpioBuilder,
) -> Result<usize> {
    let mut elf_checked = 0usize;
    let mut packed_libs = BTreeSet::new();

    for exe in executables {
        let rel = exe.trim_start_matches('/');
        let real_rel = pack_path_with_symlinks(chroot_root, rel, cpio)?;
        let real_path = chroot_root.join(&real_rel);
        let head = fs::read(&real_path)
            .with_context(|| format!("reading executable '{}'", real_path.display()))?;
        if head.len() < 4 || &head[0..4] != b"\x7fELF" {
            // Shell script wrapper (e.g. mkfs/grub helper): no ELF dynamic deps.
            continue;
        }
        let guest_exe = format!("/{real_rel}");
        pack_elf_ldd_dependencies(chroot_root, &guest_exe, &mut packed_libs, cpio)?;
        elf_checked += 1;
    }

    for overlay_exe in overlay_elfs {
        let rel = overlay_exe.trim_start_matches('/');
        let full_path = chroot_root.join(rel);
        let head = fs::read(&full_path)
            .with_context(|| format!("reading staged overlay ELF '{}'", full_path.display()))?;
        ensure!(
            head.len() >= 4 && &head[0..4] == b"\x7fELF",
            "staged overlay binary '{overlay_exe}' is not a valid ELF executable"
        );
        pack_elf_ldd_dependencies(chroot_root, overlay_exe, &mut packed_libs, cpio)?;
        elf_checked += 1;
    }
    Ok(elf_checked)
}

fn pack_elf_ldd_dependencies(
    chroot_root: &Path,
    guest_exe: &str,
    packed_libs: &mut BTreeSet<String>,
    cpio: &mut CpioBuilder,
) -> Result<()> {
    let out = Command::new("/usr/bin/chroot")
        .arg(chroot_root)
        .args(["/usr/bin/ldd", guest_exe])
        .output()
        .with_context(|| format!("running chroot ldd on {guest_exe}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure!(
        out.status.success() && !stdout.contains("not found") && !stderr.contains("not found"),
        "ldd failed for {guest_exe} ({}):\nstdout: {stdout}\nstderr: {stderr}",
        out.status
    );
    for lib in parse_ldd_resolved_paths(&stdout)? {
        let normalized_rel = normalize_usr_lib_rel(&lib).with_context(|| {
            format!("ldd for {guest_exe} resolved library outside /usr/lib/: '{lib}'")
        })?;
        if packed_libs.insert(normalized_rel.clone()) {
            pack_path_with_symlinks(chroot_root, &normalized_rel, cpio)?;
        }
    }
    Ok(())
}

fn normalize_usr_lib_rel(lib_abs_path: &str) -> Result<String> {
    let lib_rel = lib_abs_path.trim_start_matches('/');
    let normalized = if let Some(rest) = lib_rel.strip_prefix("usr/lib64/") {
        format!("usr/lib/{rest}")
    } else if let Some(rest) = lib_rel.strip_prefix("lib64/") {
        format!("usr/lib/{rest}")
    } else if let Some(rest) = lib_rel.strip_prefix("lib/") {
        format!("usr/lib/{rest}")
    } else {
        lib_rel.to_string()
    };
    ensure!(
        normalized.starts_with("usr/lib/"),
        "shared library '{lib_abs_path}' resolved outside /usr/lib/"
    );
    Ok(normalized)
}

fn parse_ldd_resolved_paths(stdout: &str) -> Result<Vec<String>> {
    let mut libs = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("linux-vdso.so.1")
            || trimmed.contains("statically linked")
        {
            continue;
        }
        if trimmed.contains("not found") {
            bail!("unresolved shared library in ldd output: '{trimmed}'");
        }
        let path_part = if let Some((_, rhs)) = trimmed.split_once(" => ") {
            rhs.trim()
        } else {
            trimmed
        };
        let path = path_part
            .rsplit_once(" (0x")
            .map(|(head, _)| head)
            .unwrap_or(path_part)
            .trim();
        ensure!(
            path.starts_with('/'),
            "unexpected non-absolute ldd entry: '{trimmed}'"
        );
        libs.push(path.to_string());
    }
    Ok(libs)
}

fn collect_kernel_modules(
    chroot_root: &Path,
    expected_kernel_release: &str,
    root_modules: &[&str],
    cpio: &mut CpioBuilder,
) -> Result<usize> {
    let mod_dir = chroot_root
        .join("usr/lib/modules")
        .join(expected_kernel_release);
    let dep_text = fs::read_to_string(mod_dir.join("modules.dep"))
        .with_context(|| format!("reading {}/modules.dep", mod_dir.display()))?;
    let builtin_text = fs::read_to_string(mod_dir.join("modules.builtin"))
        .with_context(|| format!("reading {}/modules.builtin", mod_dir.display()))?;
    let resolved = resolve_modules_dep_order(&dep_text, &builtin_text, root_modules)?;
    ensure!(
        !resolved.is_empty(),
        "resolved kernel module list is unexpectedly empty"
    );

    cpio.add_file(
        "usr/lib/modules/modules.builtin",
        0o444,
        builtin_text.into_bytes(),
    )?;
    cpio.add_file("usr/lib/modules/modules.dep", 0o444, dep_text.into_bytes())?;
    cpio.add_file(
        "usr/lib/modules/load-order.txt",
        0o444,
        format!("{}\n", resolved.join("\n")).into_bytes(),
    )?;

    for rel in &resolved {
        let src = mod_dir.join(rel);
        let bytes = fs::read(&src)
            .with_context(|| format!("missing resolved kernel module {}", src.display()))?;
        let fname = rel.rsplit('/').next().unwrap_or(rel);
        cpio.add_file(&format!("usr/lib/modules/{fname}"), 0o644, bytes)?;
    }
    Ok(resolved.len())
}

fn collect_data_dirs(chroot_root: &Path, dirs: &[&str], cpio: &mut CpioBuilder) -> Result<()> {
    for rel_dir in dirs {
        let root = chroot_root.join(rel_dir);
        ensure!(
            root.is_dir(),
            "required non-ELF runtime data directory '/{rel_dir}' missing from base"
        );
        let mut count = 0usize;
        pack_dir_recursive(chroot_root, &root, cpio, &mut count)?;
        ensure!(
            count > 0,
            "required non-ELF runtime data directory '/{rel_dir}' is empty"
        );
    }
    Ok(())
}

fn pack_dir_recursive(
    chroot_root: &Path,
    dir: &Path,
    cpio: &mut CpioBuilder,
    count: &mut usize,
) -> Result<()> {
    let rel_dir = dir
        .strip_prefix(chroot_root)
        .context("stripping chroot prefix")?
        .to_string_lossy()
        .into_owned();
    cpio.add_dir(&rel_dir, 0o755)?;
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        let rel = path
            .strip_prefix(chroot_root)?
            .to_string_lossy()
            .into_owned();
        if meta.file_type().is_dir() {
            pack_dir_recursive(chroot_root, &path, cpio, count)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)?.to_string_lossy().into_owned();
            cpio.add_symlink(&rel, &target)?;
            *count += 1;
        } else if meta.file_type().is_file() {
            let mode = meta.mode() & 0o7777;
            cpio.add_file(&rel, mode, fs::read(&path)?)?;
            *count += 1;
        }
    }
    Ok(())
}

/// Packs `rel` (and any intermediate symlinks leading to its final regular file
/// target inside `chroot_root`) into `cpio`, returning the final resolved
/// relative path of the regular file.
fn pack_path_with_symlinks(
    chroot_root: &Path,
    rel: &str,
    cpio: &mut CpioBuilder,
) -> Result<String> {
    let mut cur = rel.trim_start_matches('/').to_string();
    for _ in 0..16 {
        let full = chroot_root.join(&cur);
        let meta = fs::symlink_metadata(&full)
            .with_context(|| format!("missing required file '/{cur}' in verified base"))?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&full)?.to_string_lossy().into_owned();
            if !cpio.contains_path(&cur) {
                cpio.add_symlink(&cur, &target)?;
            }
            cur = resolve_rel_symlink(&cur, &target)?;
        } else if meta.file_type().is_file() {
            if !cpio.contains_path(&cur) {
                let mode = meta.mode() & 0o7777;
                cpio.add_file(&cur, mode, fs::read(&full)?)?;
            }
            return Ok(cur);
        } else {
            bail!("expected regular file or symlink at '/{cur}'");
        }
    }
    bail!("symlink loop resolving '/{rel}' in base");
}

fn resolve_rel_symlink(link_rel: &str, target: &str) -> Result<String> {
    let mut parts: Vec<String> = Vec::new();
    if target.starts_with('/') {
        for seg in target.trim_start_matches('/').split('/') {
            apply_path_seg(&mut parts, seg)?;
        }
    } else {
        if let Some((parent, _)) = link_rel.rsplit_once('/') {
            for seg in parent.split('/') {
                if !seg.is_empty() {
                    parts.push(seg.to_string());
                }
            }
        }
        for seg in target.split('/') {
            apply_path_seg(&mut parts, seg)?;
        }
    }
    // Normalize merged-usr leading lib/lib64/bin/sbin and usr/{lib64,sbin} -> usr/{lib,bin}.
    if let Some(first) = parts.first().map(String::as_str)
        && matches!(first, "bin" | "sbin")
    {
        parts[0] = "bin".to_string();
        parts.insert(0, "usr".to_string());
    } else if let Some(first) = parts.first().map(String::as_str)
        && matches!(first, "lib" | "lib64")
    {
        parts[0] = "lib".to_string();
        parts.insert(0, "usr".to_string());
    } else if parts.len() >= 2 && parts[0] == "usr" && parts[1] == "lib64" {
        parts[1] = "lib".to_string();
    } else if parts.len() >= 2 && parts[0] == "usr" && parts[1] == "sbin" {
        parts[1] = "bin".to_string();
    }
    ensure!(!parts.is_empty(), "empty resolved symlink for '{link_rel}'");
    Ok(parts.join("/"))
}

fn apply_path_seg(parts: &mut Vec<String>, seg: &str) -> Result<()> {
    match seg {
        "" | "." => {}
        ".." => {
            parts.pop();
        }
        other => parts.push(other.to_string()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_merged_usr_lib64_and_rejects_escape() {
        assert_eq!(
            normalize_usr_lib_rel("/usr/lib64/ld-linux-x86-64.so.2").unwrap(),
            "usr/lib/ld-linux-x86-64.so.2"
        );
        assert_eq!(
            normalize_usr_lib_rel("/lib64/ld-linux-x86-64.so.2").unwrap(),
            "usr/lib/ld-linux-x86-64.so.2"
        );
        assert_eq!(
            normalize_usr_lib_rel("/usr/lib/libc.so.6").unwrap(),
            "usr/lib/libc.so.6"
        );
        assert!(normalize_usr_lib_rel("/opt/evil/libfoo.so").is_err());
    }
}
