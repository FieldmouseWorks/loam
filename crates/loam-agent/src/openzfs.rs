//! Deterministic builder-side OpenZFS compilation & installation into target
//! `base` rootfs (`M3_SPEC.md` §3.2, `I1`, `I3`, `I9`).
//!
//! Compiles OpenZFS userspace and out-of-tree kernel modules (`zfs.ko`,
//! `spl.ko`) inside an ephemeral `overlayfs` chroot layered over `base_root`
//! (so build-only packages like `linux-lts-headers`, `make`, `bc`, and `pahole`
//! never pollute production `/usr`), stages `make install` into an isolated
//! staging tree (never mutating an active overlayfs `lowerdir`), merges the
//! verified runtime files into `base_root`, compresses modules deterministically
//! with single-threaded `zstd`, updates `depmod` and `ldconfig`, verifies
//! `modinfo`/`modules.dep`/ELF ABI, and writes source-derived
//! `/usr/share/loam/zfs-features.json`.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::LockedPkgSpec;
use loam_core::systemd::resolve_modules_dep_order;
use loam_core::zfs_compat::{
    OPENZFS_CONFIGURE_FLAGS, OPENZFS_DETERMINISTIC_ENV, OPENZFS_MODULE_ZSTD_ARGS,
    ZFS_FEATURES_USR_REL, extract_zfs_features_from_source,
};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

use crate::elf_abi::verify_elf_abi_in_base;
use crate::pacman::{install_additional_locked_packages, mount_chroot_api, unmount_chroot_api};

const ZFS_SRC_CHROOT_PATH: &str = "/build/zfs-src";
const ZFS_STAGE_CHROOT_PATH: &str = "/mnt/zfs-stage";

#[derive(Debug, Clone)]
pub(crate) struct OpenZfsBuildOutcome {
    pub openzfs_version: String,
    pub zfs_features_count: usize,
}

/// Compiles OpenZFS from the locked source tarball inside an ephemeral
/// overlayfs chroot and installs runtime userspace, kernel modules, and
/// source-derived `/usr/share/loam/zfs-features.json` into `base_root` BEFORE
/// `finalize_arch_base` audits `/usr/lib/systemd/*` (`M3_SPEC.md` §3.2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_and_install_openzfs_into_base(
    base_root: &Path,
    in_dir: &Path,
    work: &Path,
    expected_kernel_release: &str,
    keyring_filename: &str,
    zfs_version: &str,
    zfs_tarball_filename: &str,
    zfs_build_packages: &[LockedPkgSpec],
    pacman_invocations: &mut u64,
) -> Result<OpenZfsBuildOutcome> {
    ensure!(
        !zfs_version.is_empty() && !zfs_tarball_filename.is_empty(),
        "OpenZFS version and tarball filename must not be empty"
    );
    ensure!(
        !zfs_tarball_filename.contains('/') && !zfs_tarball_filename.contains(".."),
        "unsafe OpenZFS tarball filename '{zfs_tarball_filename}'"
    );
    let tarball = in_dir.join("locked-zfs").join(zfs_tarball_filename);
    ensure!(
        tarball.is_file(),
        "locked OpenZFS tarball missing at {}",
        tarball.display()
    );

    let zfs_work = work.join("zfs-build");
    let _ = fs::remove_dir_all(&zfs_work);
    let upper = zfs_work.join("upper");
    let ovl_work = zfs_work.join("ovl-work");
    let merged = zfs_work.join("merged");
    let stage = zfs_work.join("stage");
    fs::create_dir_all(&upper)?;
    fs::create_dir_all(&ovl_work)?;
    fs::create_dir_all(&merged)?;
    fs::create_dir_all(&stage)?;

    let ovl_opts = CString::new(format!(
        "lowerdir={},upperdir={},workdir={}",
        base_root.display(),
        upper.display(),
        ovl_work.display()
    ))
    .context("building overlayfs mount options")?;
    mount(
        "overlay",
        &merged,
        "overlay",
        MountFlags::empty(),
        Some(ovl_opts.as_c_str()),
    )
    .with_context(|| {
        format!(
            "mounting ephemeral OpenZFS overlayfs at {}",
            merged.display()
        )
    })?;

    let build_res = run_openzfs_build_in_overlay(
        &merged,
        &stage,
        &tarball,
        in_dir,
        expected_kernel_release,
        keyring_filename,
        zfs_build_packages,
        pacman_invocations,
    );

    // Always unmount the overlayfs cleanly BEFORE mutating `base_root` (its
    // `lowerdir`), keeping Linux overlayfs semantics strictly valid.
    let umount_res = unmount(&merged, UnmountFlags::DETACH)
        .with_context(|| format!("unmounting OpenZFS overlayfs {}", merged.display()));
    let zfeature_common_c = build_res?;
    umount_res?;

    let merge_res = (|| -> Result<OpenZfsBuildOutcome> {
        merge_staged_openzfs_into_base(&stage, base_root, expected_kernel_release)?;
        compress_and_index_openzfs_modules(base_root, expected_kernel_release, zfs_version)?;
        refresh_base_ldconfig(base_root)?;
        verify_openzfs_userspace_abi(base_root)?;

        let compat_dir = base_root.join("usr/share/zfs/compatibility.d");
        let features = extract_zfs_features_from_source(
            &zfeature_common_c,
            &compat_dir,
            zfs_version,
            expected_kernel_release,
        )
        .context("extracting source-derived OpenZFS feature manifest")?;
        let features_count = features.supported_rw_features.len();
        let features_dst = base_root.join("usr").join(ZFS_FEATURES_USR_REL);
        if let Some(parent) = features_dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&features_dst, to_jcs_bytes(&features)?)
            .context("writing /usr/share/loam/zfs-features.json")?;
        fs::set_permissions(&features_dst, fs::Permissions::from_mode(0o644))?;

        Ok(OpenZfsBuildOutcome {
            openzfs_version: zfs_version.to_string(),
            zfs_features_count: features_count,
        })
    })();

    let _ = fs::remove_dir_all(&zfs_work);
    merge_res
}

#[allow(clippy::too_many_arguments)]
fn run_openzfs_build_in_overlay(
    merged: &Path,
    stage: &Path,
    tarball: &Path,
    in_dir: &Path,
    expected_kernel_release: &str,
    keyring_filename: &str,
    zfs_build_packages: &[LockedPkgSpec],
    pacman_invocations: &mut u64,
) -> Result<String> {
    install_additional_locked_packages(
        merged,
        &in_dir.join("locked-arch"),
        zfs_build_packages,
        keyring_filename,
        pacman_invocations,
    )
    .context("installing locked zfs_build_packages into ephemeral overlayfs")?;

    let src_dir = merged.join(ZFS_SRC_CHROOT_PATH.trim_start_matches('/'));
    fs::create_dir_all(&src_dir)?;
    let extract = Command::new("/usr/bin/tar")
        .args(["-xzf"])
        .arg(tarball)
        .arg("-C")
        .arg(&src_dir)
        .args(["--strip-components=1", "--no-same-owner"])
        .output()
        .with_context(|| format!("extracting {}", tarball.display()))?;
    ensure!(
        extract.status.success(),
        "extracting OpenZFS tarball failed ({}): {}",
        extract.status,
        String::from_utf8_lossy(&extract.stderr)
    );

    let zfeature_path = src_dir.join("module/zcommon/zfeature_common.c");
    let zfeature_common_c = fs::read_to_string(&zfeature_path)
        .with_context(|| format!("reading {}", zfeature_path.display()))?;

    let stage_mnt = merged.join(ZFS_STAGE_CHROOT_PATH.trim_start_matches('/'));
    let tmp_mnt = merged.join("tmp");
    fs::create_dir_all(&stage_mnt)?;
    fs::create_dir_all(&tmp_mnt)?;

    mount_chroot_api(merged)?;
    let mut extra_mounts: Vec<PathBuf> = Vec::new();
    let mount_res: Result<()> = (|| {
        mount(
            "tmpfs",
            &tmp_mnt,
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV,
            None,
        )
        .context("mounting tmpfs at overlay /tmp")?;
        extra_mounts.push(tmp_mnt.clone());

        mount(stage, &stage_mnt, "", MountFlags::BIND, None)
            .context("bind-mounting OpenZFS staging directory")?;
        extra_mounts.push(stage_mnt.clone());
        Ok(())
    })();

    let compile_res = mount_res
        .and_then(|()| run_openzfs_configure_make_install(merged, expected_kernel_release));

    for mnt in extra_mounts.into_iter().rev() {
        let _ = unmount(&mnt, UnmountFlags::DETACH);
    }
    let api_umount = unmount_chroot_api(merged);
    compile_res?;
    api_umount?;
    Ok(zfeature_common_c)
}

fn run_openzfs_configure_make_install(merged: &Path, expected_kernel_release: &str) -> Result<()> {
    let linux_build = format!("/usr/lib/modules/{expected_kernel_release}/build");
    let mut configure_args: Vec<String> = OPENZFS_CONFIGURE_FLAGS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    configure_args.push(format!("--with-linux={linux_build}"));
    configure_args.push(format!("--with-linux-obj={linux_build}"));

    let shell_script = format!(
        "set -euo pipefail\n\
         cd {ZFS_SRC_CHROOT_PATH}\n\
         ./configure {cfg}\n\
         make -j4\n\
         make DESTDIR={ZFS_STAGE_CHROOT_PATH} INSTALL_MOD_PATH={ZFS_STAGE_CHROOT_PATH} DONT_DELETE_MODULES_FILES=1 install\n",
        cfg = configure_args.join(" ")
    );

    let mut env_args: Vec<String> = vec![
        "/usr/bin/env".into(),
        "-i".into(),
        "PATH=/usr/bin".into(),
        "HOME=/tmp".into(),
        "TMPDIR=/tmp".into(),
    ];
    for (k, v) in OPENZFS_DETERMINISTIC_ENV {
        env_args.push(format!("{k}={v}"));
    }
    env_args.push("/usr/bin/bash".into());
    env_args.push("-c".into());
    env_args.push(shell_script);

    let out = Command::new("/usr/bin/chroot")
        .arg(merged)
        .args(&env_args)
        .output()
        .context("running chroot OpenZFS configure/make/install")?;

    ensure!(
        out.status.success(),
        "OpenZFS build failed ({}):\n--- stdout tail ---\n{}\n--- stderr tail ---\n{}",
        out.status,
        tail_lines(&String::from_utf8_lossy(&out.stdout), 80),
        tail_lines(&String::from_utf8_lossy(&out.stderr), 80)
    );
    Ok(())
}

/// Merges staged OpenZFS artifacts from `stage` into `base_root/usr`, stripping
/// build-only/test/conflicting files (`usr/src`, `usr/share/zfs/zfs-tests`,
/// `*.la`, `zfs-mount-generator`, `modules-load.d/zfs.conf`) and failing closed
/// if any OpenZFS file attempts to overwrite an existing Arch package file.
fn merge_staged_openzfs_into_base(
    stage: &Path,
    base_root: &Path,
    expected_kernel_release: &str,
) -> Result<()> {
    // 1. Copy compiled kernel modules strictly from `lib/modules/<krel>/extra`
    //    into `base_root/usr/lib/modules/<krel>/extra`, never touching Arch's
    //    `modules.builtin` or `modules.order`.
    let stage_extra = stage
        .join("lib/modules")
        .join(expected_kernel_release)
        .join("extra");
    let stage_usr_extra = stage
        .join("usr/lib/modules")
        .join(expected_kernel_release)
        .join("extra");
    let mod_extra_src = if stage_extra.is_dir() {
        stage_extra
    } else if stage_usr_extra.is_dir() {
        stage_usr_extra
    } else {
        bail!(
            "OpenZFS modules_install produced no extra/ module directory for '{expected_kernel_release}'"
        );
    };
    let mod_extra_dst = base_root
        .join("usr/lib/modules")
        .join(expected_kernel_release)
        .join("extra");
    merge_tree_no_overwrite(&mod_extra_src, &mod_extra_dst, &|_| false)?;

    // 2. Copy staged `usr/` artifacts into `base_root/usr/`, pruning build/test
    //    artifacts and unreviewed generator/autoload hooks before auditing.
    let stage_usr = stage.join("usr");
    ensure!(
        stage_usr.is_dir(),
        "OpenZFS make install produced no usr/ tree in staging directory"
    );
    merge_tree_no_overwrite(&stage_usr, &base_root.join("usr"), &|rel_under_usr| {
        should_prune_staged_usr_rel(rel_under_usr)
    })?;
    Ok(())
}

fn should_prune_staged_usr_rel(rel: &str) -> bool {
    rel == "src"
        || rel.starts_with("src/")
        || rel == "lib/modules"
        || rel.starts_with("lib/modules/")
        || rel == "share/zfs/zfs-tests"
        || rel.starts_with("share/zfs/zfs-tests/")
        || rel == "lib/systemd/system-generators/zfs-mount-generator"
        || rel == "lib/systemd/system-preset/50-zfs.preset"
        || rel == "lib/modules-load.d/zfs.conf"
        || rel.ends_with(".la")
}

fn merge_tree_no_overwrite(
    src_root: &Path,
    dst_root: &Path,
    should_skip: &dyn Fn(&str) -> bool,
) -> Result<()> {
    merge_tree_rec(src_root, src_root, dst_root, should_skip)
}

fn merge_tree_rec(
    root: &Path,
    cur_src: &Path,
    dst_root: &Path,
    should_skip: &dyn Fn(&str) -> bool,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(cur_src)
        .with_context(|| format!("reading staged dir {}", cur_src.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let src_path = entry.path();
        let rel = src_path
            .strip_prefix(root)
            .context("stripping staged root prefix")?
            .to_string_lossy()
            .into_owned();
        if should_skip(&rel) {
            continue;
        }
        let dst_path = dst_root.join(&rel);
        let meta = fs::symlink_metadata(&src_path)
            .with_context(|| format!("lstat staged {}", src_path.display()))?;
        let ft = meta.file_type();
        if ft.is_dir() {
            match fs::symlink_metadata(&dst_path) {
                Ok(dm) => {
                    ensure!(
                        dm.file_type().is_dir() && !dm.file_type().is_symlink(),
                        "staged OpenZFS directory '{rel}' collides with non-directory in base"
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir_all(&dst_path)?;
                    fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o755))?;
                }
                Err(e) => return Err(e).with_context(|| format!("lstat {}", dst_path.display())),
            }
            merge_tree_rec(root, &src_path, dst_root, should_skip)?;
        } else if ft.is_symlink() {
            ensure!(
                matches!(
                    fs::symlink_metadata(&dst_path),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                ),
                "staged OpenZFS symlink '{rel}' collides with existing base entry"
            );
            let target = fs::read_link(&src_path)?;
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent)?;
            }
            symlink(&target, &dst_path).with_context(|| {
                format!(
                    "creating symlink {} -> {}",
                    dst_path.display(),
                    target.display()
                )
            })?;
        } else if ft.is_file() {
            ensure!(
                matches!(
                    fs::symlink_metadata(&dst_path),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                ),
                "staged OpenZFS file '{rel}' collides with existing base entry"
            );
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&src_path, &dst_path)
                .with_context(|| format!("copying staged OpenZFS file '{rel}'"))?;
            fs::set_permissions(&dst_path, meta.permissions())?;
        } else {
            bail!("unsupported file type in staged OpenZFS tree at '{rel}'");
        }
    }
    Ok(())
}

/// Compresses all installed OpenZFS `.ko` files deterministically (`zstd -T1 -9`),
/// rebuilds `modules.dep` via `depmod`, and verifies `modinfo` + zero unresolved
/// module dependencies for `zfs` and `spl` (`M3_SPEC.md` §3.2).
fn compress_and_index_openzfs_modules(
    base_root: &Path,
    expected_kernel_release: &str,
    expected_zfs_version: &str,
) -> Result<()> {
    let mod_dir = base_root
        .join("usr/lib/modules")
        .join(expected_kernel_release);
    let extra_dir = mod_dir.join("extra");
    let mut mod_files = Vec::new();
    collect_module_files(&extra_dir, &mut mod_files)?;
    mod_files.sort();
    ensure!(
        !mod_files.is_empty(),
        "no OpenZFS .ko or .ko.zst files found under {}",
        extra_dir.display()
    );

    let mut seen_names = BTreeSet::new();
    for path in &mod_files {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("non-UTF8 OpenZFS module filename")?;
        let ko_path = if let Some(stem) = fname.strip_suffix(".zst") {
            // Arch's linux-lts Kbuild sets CONFIG_MODULE_COMPRESS_ZSTD=y with
            // multi-threaded `zstd -T0`; decompress and recompress strictly
            // single-threaded (`-T1 -9`) for deterministic I1 bytes.
            let decomp = Command::new("/usr/bin/zstd")
                .args(["-d", "--rm", "--no-progress", "-q"])
                .arg(path)
                .output()
                .with_context(|| format!("decompressing Kbuild module {}", path.display()))?;
            ensure!(
                decomp.status.success(),
                "zstd -d of {} failed: {}",
                path.display(),
                String::from_utf8_lossy(&decomp.stderr)
            );
            seen_names.insert(stem.to_string());
            path.with_file_name(stem)
        } else {
            seen_names.insert(fname.to_string());
            path.clone()
        };
        let zst = Command::new("/usr/bin/zstd")
            .args(OPENZFS_MODULE_ZSTD_ARGS)
            .args(["--rm", "--no-progress", "-q"])
            .arg(&ko_path)
            .output()
            .with_context(|| format!("compressing {}", ko_path.display()))?;
        ensure!(
            zst.status.success(),
            "zstd compression of {} failed: {}",
            ko_path.display(),
            String::from_utf8_lossy(&zst.stderr)
        );
    }
    for req in ["zfs.ko", "spl.ko"] {
        ensure!(
            seen_names.contains(req),
            "compiled OpenZFS modules missing required '{req}' (found {seen_names:?})"
        );
    }

    let depmod = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/depmod", "-a", expected_kernel_release])
        .output()
        .context("running chroot depmod after OpenZFS module install")?;
    ensure!(
        depmod.status.success(),
        "chroot depmod failed ({}): {}",
        depmod.status,
        String::from_utf8_lossy(&depmod.stderr)
    );

    for module in ["spl", "zfs"] {
        verify_modinfo_in_base(
            base_root,
            expected_kernel_release,
            expected_zfs_version,
            module,
        )?;
    }

    let dep_text = fs::read_to_string(mod_dir.join("modules.dep"))
        .context("reading updated modules.dep after OpenZFS depmod")?;
    let builtin_text = fs::read_to_string(mod_dir.join("modules.builtin"))
        .context("reading modules.builtin after OpenZFS depmod")?;
    let resolved = resolve_modules_dep_order(&dep_text, &builtin_text, &["spl", "zfs"])
        .context("resolving OpenZFS module dependency closure in modules.dep")?;
    ensure!(
        resolved.iter().any(|p| p.ends_with("/zfs.ko.zst"))
            && resolved.iter().any(|p| p.ends_with("/spl.ko.zst")),
        "resolved modules.dep closure missing zfs.ko.zst or spl.ko.zst: {resolved:?}"
    );
    Ok(())
}

fn collect_module_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            collect_module_files(&path, out)?;
        } else if meta.file_type().is_file() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.ends_with(".ko") || name.ends_with(".ko.zst") {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn verify_modinfo_in_base(
    base_root: &Path,
    expected_kernel_release: &str,
    expected_zfs_version: &str,
    module: &str,
) -> Result<()> {
    let out = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/modinfo", "-k", expected_kernel_release, module])
        .output()
        .with_context(|| format!("running chroot modinfo for '{module}'"))?;
    ensure!(
        out.status.success(),
        "modinfo {module} failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut vermagic = None;
    let mut version = None;
    let mut filename = None;
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k.trim() {
                "vermagic" => vermagic = Some(val.to_string()),
                "version" => version = Some(val.to_string()),
                "filename" => filename = Some(val.to_string()),
                _ => {}
            }
        }
    }
    let vermagic = vermagic.with_context(|| format!("modinfo {module} missing vermagic"))?;
    let version = version.with_context(|| format!("modinfo {module} missing version"))?;
    let filename = filename.with_context(|| format!("modinfo {module} missing filename"))?;
    ensure!(
        vermagic.starts_with(&format!("{expected_kernel_release} ")),
        "modinfo {module} vermagic '{vermagic}' does not match '{expected_kernel_release}'"
    );
    ensure!(
        version == expected_zfs_version || version.starts_with(&format!("{expected_zfs_version}-")),
        "modinfo {module} version '{version}' does not match '{expected_zfs_version}'"
    );
    ensure!(
        filename.ends_with(".ko.zst"),
        "modinfo {module} filename '{filename}' must be zstd-compressed (.ko.zst)"
    );
    Ok(())
}

fn refresh_base_ldconfig(base_root: &Path) -> Result<()> {
    let out = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .arg("/usr/bin/ldconfig")
        .output()
        .context("running chroot ldconfig after OpenZFS install")?;
    ensure!(
        out.status.success(),
        "chroot ldconfig failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn verify_openzfs_userspace_abi(base_root: &Path) -> Result<()> {
    for bin in ["/usr/bin/zfs", "/usr/bin/zpool", "/usr/lib/udev/zvol_id"] {
        verify_elf_abi_in_base(base_root, bin)
            .with_context(|| format!("verifying OpenZFS ELF/ldd/VERNEED ABI for {bin}"))?;
    }
    Ok(())
}

fn tail_lines(text: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}
