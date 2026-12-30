use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use loam_core::systemd::resolve_modules_dep_order;
use loam_core::vendor_units::VendorUnitsBaseline;
use serde::Serialize;

const FORBIDDEN_RESIDUALS: &[&str] = &[
    "etc/pacman.d/gnupg",
    "var/cache/pacman/pkg",
    "etc/machine-id",
    "var/lib/systemd/random-seed",
];

const TIER3_REQUIRED_MODULES: &[&str] = &["ext4", "erofs", "overlay", "9p", "9pnet_virtio"];

#[derive(Debug, Clone, Serialize)]
pub struct FinalizeSummary {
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

/// Applies the explicit Arch `/etc` disposition contract (`M1_SPEC.md` §5.3):
/// derives Tier 3 module load order from finalized `modules.dep`, enforces the
/// reviewed `vendor-units.lock.toml` baseline over `/usr/lib/systemd/system`,
/// validates `/etc/ld.so.cache` mappings against `/usr`, strips forbidden
/// residuals, validates account UID/GID non-overlap, and stages retained vendor
/// `/etc` artifacts under `usr/share/loam/vendor-etc/`.
pub fn finalize_arch_base(
    base_root: &Path,
    expected_kernel_release: &str,
    vendor_baseline: &VendorUnitsBaseline,
) -> Result<FinalizeSummary> {
    let mod_dir = base_root
        .join("usr/lib/modules")
        .join(expected_kernel_release);
    let dep_text = fs::read_to_string(mod_dir.join("modules.dep"))
        .with_context(|| format!("reading finalized {}/modules.dep", mod_dir.display()))?;
    let builtin_text = fs::read_to_string(mod_dir.join("modules.builtin"))
        .with_context(|| format!("reading finalized {}/modules.builtin", mod_dir.display()))?;
    let tier3_modules =
        resolve_modules_dep_order(&dep_text, &builtin_text, TIER3_REQUIRED_MODULES)?;
    let modules_dep_lines = dep_text.lines().count();

    // Enforce the reviewed Arch vendor systemd baseline over /usr/lib/systemd/system (I3)
    // and ensure higher-priority /usr/local/lib/systemd/system contains no unreviewed units/edges.
    let vendor_units = vendor_baseline.verify_dir(&base_root.join("usr/lib/systemd/system"))?;
    ensure_confined_subdir_absent_or_empty(
        base_root,
        &["usr", "local", "lib", "systemd", "system"],
    )?;

    // Strip forbidden residuals and undeclared /etc/systemd/system links.
    for rel in FORBIDDEN_RESIDUALS {
        remove_if_exists(&base_root.join(rel))?;
    }
    strip_ssh_host_keys(&base_root.join("etc/ssh"))?;
    remove_if_exists(&base_root.join("etc/systemd/system"))?;

    for rel in FORBIDDEN_RESIDUALS {
        ensure!(
            !base_root.join(rel).exists(),
            "forbidden residual '{rel}' still present after finalization"
        );
    }
    ensure!(
        !base_root.join("etc/systemd/system").exists(),
        "undeclared etc/systemd/system survived finalization"
    );
    assert_no_ssh_host_keys(&base_root.join("etc/ssh"))?;

    // Validate vendor accounts do not overlap reserved host UID/GID ranges (1001, 2000..=2999).
    let vendor_passwd_entries = validate_account_file(&base_root.join("etc/passwd"), "passwd")?;
    let vendor_group_entries = validate_account_file(&base_root.join("etc/group"), "group")?;

    // Validate etc/ld.so.cache entries in target base against finalized /usr.
    let ld_so_cache_entries = validate_ld_so_cache(base_root)?;

    // Retain approved vendor /etc artifacts inside usr/share/loam/vendor-etc/.
    let vendor_etc_dst = base_root.join("usr/share/loam/vendor-etc");
    remove_if_exists(&vendor_etc_dst)?;
    fs::create_dir_all(&vendor_etc_dst)?;

    copy_tree(
        &base_root.join("etc/ca-certificates/extracted"),
        &vendor_etc_dst.join("ca-certificates/extracted"),
    )
    .context("retaining etc/ca-certificates/extracted")?;
    copy_tree(&base_root.join("etc/ssl"), &vendor_etc_dst.join("ssl"))
        .context("retaining etc/ssl")?;

    let ld_cache_src = base_root.join("etc/ld.so.cache");
    let ld_cache_meta = fs::metadata(&ld_cache_src).context("missing etc/ld.so.cache")?;
    ensure!(ld_cache_meta.len() > 0, "etc/ld.so.cache is empty");
    fs::copy(&ld_cache_src, vendor_etc_dst.join("ld.so.cache"))?;

    let ca_bundle = vendor_etc_dst.join("ca-certificates/extracted/tls-ca-bundle.pem");
    let ca_meta = fs::metadata(&ca_bundle)
        .with_context(|| format!("missing retained CA bundle {}", ca_bundle.display()))?;
    ensure!(ca_meta.len() > 0, "retained tls-ca-bundle.pem is empty");

    for acct in ["passwd", "group", "shadow", "gshadow"] {
        let src = base_root.join("etc").join(acct);
        ensure!(src.is_file(), "missing vendor etc/{acct}");
        fs::copy(&src, vendor_etc_dst.join(acct))?;
    }

    Ok(FinalizeSummary {
        modules_dep_lines,
        tier3_modules,
        vendor_units_files: vendor_units.unit_files,
        vendor_units_symlinks: vendor_units.symlinks,
        vendor_units_edges: vendor_units.wants_or_requires_edges,
        ld_so_cache_bytes: ld_cache_meta.len(),
        ld_so_cache_entries,
        ca_bundle_bytes: ca_meta.len(),
        vendor_passwd_entries,
        vendor_group_entries,
    })
}

/// Parses `/etc/ld.so.cache` using the target base's own `ldconfig -p` and
/// resolves every mapped library path inside the target base via chroot
/// `realpath -e`, asserting every resolved path stays under `/usr/lib/`.
fn validate_ld_so_cache(base_root: &Path) -> Result<usize> {
    let out = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/ldconfig", "-p"])
        .output()
        .context("running chroot ldconfig -p to validate etc/ld.so.cache")?;
    ensure!(
        out.status.success(),
        "chroot ldconfig -p failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut targets = Vec::new();
    let mut seen_sonames = BTreeSet::new();
    for line in stdout.lines().skip(1) {
        let trimmed = line.trim();
        let Some((lhs, rhs)) = trimmed.split_once(" => ") else {
            continue;
        };
        let soname = lhs.split_whitespace().next().unwrap_or("");
        let target_abs = rhs.trim();
        ensure!(
            target_abs.starts_with("/usr/lib/"),
            "ld.so.cache entry '{soname}' points outside /usr/lib/: '{target_abs}'"
        );
        seen_sonames.insert(soname.to_string());
        targets.push(target_abs.to_string());
    }
    ensure!(
        !targets.is_empty(),
        "ldconfig -p reported zero cache entries"
    );
    for req in ["libc.so.6", "libgcc_s.so.1"] {
        ensure!(
            seen_sonames.contains(req),
            "ld.so.cache missing required library '{req}'"
        );
    }

    // Batch-resolve all target paths INSIDE base_root so absolute symlinks and
    // parent traversals are resolved against the target base, never the builder.
    let mut unique_targets: Vec<&str> = targets
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    unique_targets.sort_unstable();
    let rp = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/realpath", "-e", "--"])
        .args(&unique_targets)
        .output()
        .context("resolving ld.so.cache mappings inside base_root")?;
    ensure!(
        rp.status.success(),
        "chroot realpath -e failed for ld.so.cache targets ({}): {}",
        rp.status,
        String::from_utf8_lossy(&rp.stderr)
    );
    let resolved_lines: Vec<&str> = std::str::from_utf8(&rp.stdout)
        .context("non-UTF8 realpath output")?
        .lines()
        .collect();
    ensure!(
        resolved_lines.len() == unique_targets.len(),
        "realpath line count {} != target count {}",
        resolved_lines.len(),
        unique_targets.len()
    );
    for (orig, resolved) in unique_targets.iter().zip(resolved_lines.iter()) {
        ensure!(
            resolved.starts_with("/usr/lib/"),
            "ld.so.cache target '{orig}' resolved outside /usr/lib/ to '{resolved}'"
        );
    }
    Ok(targets.len())
}

/// Checks every component along `segments` under `root` without following
/// symlinks: returns `Ok(())` if any component is missing or if the leaf is an
/// empty real directory; fails if any component is a symlink/non-directory or
/// if the leaf directory contains any entry.
fn ensure_confined_subdir_absent_or_empty(root: &Path, segments: &[&str]) -> Result<()> {
    let mut cursor = root.to_path_buf();
    for seg in segments {
        cursor.push(seg);
        match fs::symlink_metadata(&cursor) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("lstat {}", cursor.display())),
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                    "unreviewed symlink or non-directory at {}",
                    cursor.display()
                );
            }
        }
    }
    let mut entries = fs::read_dir(&cursor)?;
    ensure!(
        entries.next().is_none(),
        "unreviewed vendor systemd entries found under {}",
        cursor.display()
    );
    Ok(())
}

fn validate_account_file(path: &Path, label: &str) -> Result<usize> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading vendor {label} at {}", path.display()))?;
    let mut count = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        ensure!(cols.len() >= 3, "malformed {label} line: '{trimmed}'");
        let name = cols[0];
        let id: u32 = cols[2]
            .parse()
            .with_context(|| format!("invalid numeric id in {label} for '{name}'"))?;
        ensure!(
            id != 1001 && !(2000..=2999).contains(&id),
            "vendor {label} entry '{name}' id={id} collides with reserved host range"
        );
        count += 1;
    }
    ensure!(count > 0, "vendor {label} is empty");
    Ok(count)
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(path)
                    .with_context(|| format!("removing dir {}", path.display()))?;
            } else {
                fs::remove_file(path)
                    .with_context(|| format!("removing file {}", path.display()))?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    }
    Ok(())
}

fn strip_ssh_host_keys(ssh_dir: &Path) -> Result<()> {
    if !ssh_dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(ssh_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("ssh_host_") {
            remove_if_exists(&entry.path())?;
        }
    }
    Ok(())
}

fn assert_no_ssh_host_keys(ssh_dir: &Path) -> Result<()> {
    if !ssh_dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(ssh_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        ensure!(
            !name.starts_with("ssh_host_"),
            "residual SSH host key '{}' survived finalization",
            name
        );
    }
    Ok(())
}

pub fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    let meta =
        fs::symlink_metadata(src).with_context(|| format!("lstat source {}", src.display()))?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        symlink(&target, dst)
            .with_context(|| format!("symlink {} -> {}", dst.display(), target.display()))?;
        return Ok(());
    }
    if meta.file_type().is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if meta.file_type().is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)
            .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
        let perms = meta.permissions();
        fs::set_permissions(dst, perms)?;
    }
    Ok(())
}
