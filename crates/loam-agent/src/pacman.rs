use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use loam_core::rpc::LockedPkgSpec;
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

/// Installs the exact locked Arch package closure strictly from the per-run
/// verified mirror (`locked_arch_dir`), verifying via `pacman -Sp` that the
/// resolved `(repo, name, version, filename)` set matches `locked_packages`
/// before installing with `SOURCE_DATE_EPOCH=0`.
pub fn install_locked_base(
    base_root: &Path,
    locked_arch_dir: &Path,
    locked_packages: &[LockedPkgSpec],
    keyring_filename: &str,
    pacman_invocations: &mut u64,
) -> Result<()> {
    let work = Path::new("/var/tmp/loam-pacman");
    let _ = fs::remove_dir_all(work);
    fs::create_dir_all(work)?;
    fs::create_dir_all(base_root)?;

    let gpg_dir = init_locked_gpgdir(work, &locked_arch_dir.join("core").join(keyring_filename))?;
    let conf = work.join("pacman.conf");
    write_offline_pacman_conf(&conf, locked_arch_dir)?;

    verify_exact_pacman_closure(
        work,
        &conf,
        locked_arch_dir,
        locked_packages,
        pacman_invocations,
    )?;

    let db_sync = base_root.join("var/lib/pacman/sync");
    fs::create_dir_all(&db_sync)?;
    for repo in ["core", "extra"] {
        let src = locked_arch_dir.join(repo).join(format!("{repo}.db"));
        let dst = db_sync.join(format!("{repo}.db"));
        fs::copy(&src, &dst)
            .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
    }

    let pkg_cache = work.join("pkg-cache");
    fs::create_dir_all(&pkg_cache)?;
    let pkg_names: Vec<&str> = locked_packages.iter().map(|p| p.name.as_str()).collect();

    mount_chroot_api(base_root)?;
    let install_res = run_pacman_install(
        &conf,
        base_root,
        &gpg_dir,
        &pkg_cache,
        &pkg_names,
        pacman_invocations,
    );
    let umount_res = unmount_chroot_api(base_root);
    let _ = fs::remove_dir_all(work);
    install_res?;
    umount_res?;
    Ok(())
}

/// Installs additional locked build-only Arch packages (such as
/// `linux-lts-headers` and OpenZFS build dependencies) into an already
/// populated ephemeral rootfs, asserting `pacman -Sp --needed` resolves to the
/// exact `additional_packages` set (`M3_SPEC.md` §3.1).
pub fn install_additional_locked_packages(
    target_root: &Path,
    locked_arch_dir: &Path,
    additional_packages: &[LockedPkgSpec],
    keyring_filename: &str,
    pacman_invocations: &mut u64,
) -> Result<()> {
    ensure!(
        !additional_packages.is_empty(),
        "additional locked package list must not be empty"
    );
    let work = Path::new("/var/tmp/loam-pacman-extra");
    let _ = fs::remove_dir_all(work);
    fs::create_dir_all(work)?;

    let res = (|| -> Result<()> {
        let gpg_dir =
            init_locked_gpgdir(work, &locked_arch_dir.join("core").join(keyring_filename))?;
        let conf = work.join("pacman.conf");
        write_offline_pacman_conf(&conf, locked_arch_dir)?;

        verify_exact_additional_closure(
            work,
            &conf,
            target_root,
            additional_packages,
            pacman_invocations,
        )?;

        let pkg_cache = work.join("pkg-cache");
        fs::create_dir_all(&pkg_cache)?;
        let pkg_names: Vec<&str> = additional_packages
            .iter()
            .map(|p| p.name.as_str())
            .collect();

        mount_chroot_api(target_root)?;
        let install_res = run_pacman_install_needed(
            &conf,
            target_root,
            &gpg_dir,
            &pkg_cache,
            &pkg_names,
            pacman_invocations,
        );
        let umount_res = unmount_chroot_api(target_root);
        install_res?;
        umount_res?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(work);
    res
}

fn verify_exact_additional_closure(
    work: &Path,
    conf: &Path,
    target_root: &Path,
    additional_packages: &[LockedPkgSpec],
    pacman_invocations: &mut u64,
) -> Result<()> {
    let probe_db = work.join("probe-db");
    crate::finalize::copy_tree(&target_root.join("var/lib/pacman"), &probe_db)
        .context("copying target pacman DB for additional-package closure check")?;

    let pkg_names: Vec<&str> = additional_packages
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    *pacman_invocations += 1;
    let out = Command::new("/usr/bin/pacman")
        .arg("--config")
        .arg(conf)
        .arg("--root")
        .arg(target_root)
        .arg("--dbpath")
        .arg(&probe_db)
        .args([
            "--noconfirm",
            "-Sp",
            "--needed",
            "--print-format",
            "%r\t%n\t%v\t%l",
        ])
        .args(&pkg_names)
        .output()
        .context("running pacman -Sp --needed preflight check for zfs_build_packages")?;
    ensure!(
        out.status.success(),
        "pacman -Sp --needed failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let mut resolved = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        ensure!(cols.len() == 4, "malformed pacman -Sp line: '{trimmed}'");
        let filename = cols[3].rsplit('/').next().unwrap_or(cols[3]).to_string();
        resolved.insert(LockedPkgSpec {
            repo: cols[0].to_string(),
            name: cols[1].to_string(),
            version: cols[2].to_string(),
            filename,
        });
    }

    let expected: BTreeSet<LockedPkgSpec> = additional_packages.iter().cloned().collect();
    ensure!(
        resolved == expected,
        "resolved zfs_build_packages closure diverged from lock (extra={:?}, missing={:?})",
        resolved.difference(&expected).collect::<Vec<_>>(),
        expected.difference(&resolved).collect::<Vec<_>>()
    );
    Ok(())
}

fn verify_exact_pacman_closure(
    work: &Path,
    conf: &Path,
    locked_arch_dir: &Path,
    locked_packages: &[LockedPkgSpec],
    pacman_invocations: &mut u64,
) -> Result<()> {
    let probe_root = work.join("probe-root");
    let db_sync = probe_root.join("var/lib/pacman/sync");
    fs::create_dir_all(&db_sync)?;
    for repo in ["core", "extra"] {
        fs::copy(
            locked_arch_dir.join(repo).join(format!("{repo}.db")),
            db_sync.join(format!("{repo}.db")),
        )?;
    }

    let pkg_names: Vec<&str> = locked_packages.iter().map(|p| p.name.as_str()).collect();
    *pacman_invocations += 1;
    let out = Command::new("/usr/bin/pacman")
        .arg("--config")
        .arg(conf)
        .arg("--root")
        .arg(&probe_root)
        .arg("--dbpath")
        .arg(probe_root.join("var/lib/pacman"))
        .args(["--noconfirm", "-Sp", "--print-format", "%r\t%n\t%v\t%l"])
        .args(&pkg_names)
        .output()
        .context("running pacman -Sp preflight closure check")?;
    ensure!(
        out.status.success(),
        "pacman -Sp preflight failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let mut resolved = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        ensure!(cols.len() == 4, "malformed pacman -Sp line: '{trimmed}'");
        let filename = cols[3].rsplit('/').next().unwrap_or(cols[3]).to_string();
        resolved.insert(LockedPkgSpec {
            repo: cols[0].to_string(),
            name: cols[1].to_string(),
            version: cols[2].to_string(),
            filename,
        });
    }

    let expected: BTreeSet<LockedPkgSpec> = locked_packages.iter().cloned().collect();
    ensure!(
        resolved == expected,
        "resolved pacman closure diverged from locked packages (extra={:?}, missing={:?})",
        resolved.difference(&expected).collect::<Vec<_>>(),
        expected.difference(&resolved).collect::<Vec<_>>()
    );
    Ok(())
}

fn init_locked_gpgdir(work: &Path, keyring_pkg: &Path) -> Result<PathBuf> {
    let keyring_dir = work.join("keyring");
    let gpg_dir = work.join("gnupg");
    fs::create_dir_all(&keyring_dir)?;
    fs::create_dir_all(&gpg_dir)?;

    let tar_out = Command::new("/usr/bin/tar")
        .args(["--zstd", "-xf"])
        .arg(keyring_pkg)
        .arg("-C")
        .arg(&keyring_dir)
        .arg("usr/share/pacman/keyrings")
        .output()
        .context("extracting locked archlinux-keyring")?;
    ensure!(
        tar_out.status.success(),
        "extracting keyring failed: {}",
        String::from_utf8_lossy(&tar_out.stderr)
    );

    let init_out = Command::new("/usr/bin/pacman-key")
        .arg("--gpgdir")
        .arg(&gpg_dir)
        .arg("--init")
        .output()
        .context("running pacman-key --init")?;
    ensure!(
        init_out.status.success(),
        "pacman-key --init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let pop_out = Command::new("/usr/bin/pacman-key")
        .arg("--gpgdir")
        .arg(&gpg_dir)
        .arg("--populate-from")
        .arg(keyring_dir.join("usr/share/pacman/keyrings"))
        .args(["--populate", "archlinux"])
        .output()
        .context("running pacman-key --populate archlinux")?;
    ensure!(
        pop_out.status.success(),
        "pacman-key --populate failed: {}",
        String::from_utf8_lossy(&pop_out.stderr)
    );
    Ok(gpg_dir)
}

fn run_pacman_install(
    conf: &Path,
    base_root: &Path,
    gpg_dir: &Path,
    pkg_cache: &Path,
    packages: &[&str],
    pacman_invocations: &mut u64,
) -> Result<()> {
    *pacman_invocations += 1;
    let out = Command::new("/usr/bin/pacman")
        .env("SOURCE_DATE_EPOCH", "0")
        .arg("--config")
        .arg(conf)
        .arg("--root")
        .arg(base_root)
        .arg("--dbpath")
        .arg(base_root.join("var/lib/pacman"))
        .arg("--gpgdir")
        .arg(gpg_dir)
        .arg("--cachedir")
        .arg(pkg_cache)
        .args(["--noconfirm", "-S"])
        .args(packages)
        .output()
        .context("running offline pacman -S")?;
    ensure!(
        out.status.success(),
        "offline pacman -S failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn run_pacman_install_needed(
    conf: &Path,
    target_root: &Path,
    gpg_dir: &Path,
    pkg_cache: &Path,
    packages: &[&str],
    pacman_invocations: &mut u64,
) -> Result<()> {
    *pacman_invocations += 1;
    let out = Command::new("/usr/bin/pacman")
        .env("SOURCE_DATE_EPOCH", "0")
        .arg("--config")
        .arg(conf)
        .arg("--root")
        .arg(target_root)
        .arg("--dbpath")
        .arg(target_root.join("var/lib/pacman"))
        .arg("--gpgdir")
        .arg(gpg_dir)
        .arg("--cachedir")
        .arg(pkg_cache)
        .args(["--noconfirm", "-S", "--needed"])
        .args(packages)
        .output()
        .context("running offline pacman -S --needed")?;
    ensure!(
        out.status.success(),
        "offline pacman -S --needed failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn write_offline_pacman_conf(conf_path: &Path, arch_dir: &Path) -> Result<()> {
    let text = format!(
        "[options]\n\
         Architecture = x86_64\n\
         SigLevel = TrustedOnly DatabaseOptional\n\
         LocalFileSigLevel = TrustedOnly\n\
         \n\
         [core]\n\
         Server = file://{}/core\n\
         \n\
         [extra]\n\
         Server = file://{}/extra\n",
        arch_dir.display(),
        arch_dir.display()
    );
    fs::write(conf_path, text).with_context(|| format!("writing {}", conf_path.display()))
}

pub(crate) fn mount_chroot_api(root: &Path) -> Result<()> {
    for (src, rel, fstype, flags) in [
        (
            "proc",
            "proc",
            "proc",
            MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NODEV,
        ),
        (
            "sysfs",
            "sys",
            "sysfs",
            MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NODEV,
        ),
    ] {
        let dst = root.join(rel);
        fs::create_dir_all(&dst)?;
        mount(src, &dst, fstype, flags, None)
            .with_context(|| format!("mounting {fstype} at {}", dst.display()))?;
    }
    let dev_dst = root.join("dev");
    fs::create_dir_all(&dev_dst)?;
    mount(
        "/dev",
        &dev_dst,
        "",
        MountFlags::BIND | MountFlags::REC,
        None,
    )
    .with_context(|| format!("bind-mounting /dev at {}", dev_dst.display()))?;
    Ok(())
}

pub(crate) fn unmount_chroot_api(root: &Path) -> Result<()> {
    for rel in ["dev", "sys", "proc"] {
        let dst = root.join(rel);
        if dst.exists() {
            unmount(&dst, UnmountFlags::DETACH)
                .with_context(|| format!("unmounting {}", dst.display()))?;
        }
    }
    Ok(())
}
