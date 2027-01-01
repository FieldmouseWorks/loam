use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use loam_core::jcs::to_jcs_bytes;
use loam_core::manifests::STATIC_TRUSTED_BASE_UNITS;
use loam_core::rpc::AgentFinalizeSummary;
use loam_core::seed::sha256_hex;
use loam_core::systemd::resolve_modules_dep_order;
use loam_core::vendor_units::{
    FORBIDDEN_RESIDUALS, VENDOR_UNITS_INDEX_USR_REL, VendorUnitsBaseline,
    validate_no_forbidden_residuals,
};
use loam_core::zfs_compat::{ZFS_FEATURES_USR_REL, ZfsFeaturesManifest};

const TIER3_REQUIRED_MODULES: &[&str] = &["ext4", "erofs", "overlay", "9p", "9pnet_virtio"];

/// Vendor systemd generators intentionally stripped before auditing
/// `/usr/lib/systemd/system-generators` (`I3`, `M3_SPEC.md` §3.2):
/// - `systemd-ssh-generator` auto-enables undeclared AF_UNIX/AF_VSOCK `sshd`
///   sockets whenever `/usr/bin/sshd` is present in `/usr`.
const STRIPPED_VENDOR_GENERATORS: &[&str] =
    &["usr/lib/systemd/system-generators/systemd-ssh-generator"];

/// Vendor systemd preset files intentionally stripped before auditing
/// `/usr/lib/systemd/system-preset` (`I3`, `S7`):
/// - Arch `90-systemd.preset` and `99-default.preset` carry distribution-wide
///   `enable` directives (and OpenZFS `50-zfs.preset` is pruned during staging);
///   stripping only these named files and auditing the directory against the
///   empty `[system_preset]` baseline fails closed if any package adds a new
///   unreviewed preset.
const STRIPPED_VENDOR_PRESETS: &[&str] = &[
    "usr/lib/systemd/system-preset/90-systemd.preset",
    "usr/lib/systemd/system-preset/99-default.preset",
];

/// Applies the explicit Arch `/etc` disposition contract (`M1_SPEC.md` §5.3):
/// derives Tier 3 module load order from finalized `modules.dep`, enforces the
/// reviewed `vendor-units.lock.toml` baseline over `/usr/lib/systemd/system`,
/// validates `/etc/ld.so.cache` mappings against `/usr`, strips forbidden
/// residuals, validates account UID/GID non-overlap, and stages retained vendor
/// `/etc` artifacts under `usr/share/loam/vendor-etc/`.
pub fn finalize_arch_base(
    base_root: &Path,
    expected_kernel_release: &str,
    expected_openzfs_version: &str,
    expected_zfs_features_count: usize,
    vendor_baseline: &VendorUnitsBaseline,
) -> Result<AgentFinalizeSummary> {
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

    let audited = verify_vendor_systemd_and_zfs_features(
        base_root,
        expected_kernel_release,
        expected_openzfs_version,
        expected_zfs_features_count,
        vendor_baseline,
    )?;

    // Strip forbidden residuals and undeclared /etc/systemd/system links.
    for rel in FORBIDDEN_RESIDUALS {
        remove_if_exists(&base_root.join(rel))?;
    }
    strip_ssh_host_keys(&base_root.join("etc/ssh"))?;
    validate_no_forbidden_residuals(base_root)?;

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

    // Retain & validate vendor PAM closure (/etc/pam.d and /etc/security) so
    // unprivileged user@UID.service works natively (M2_SPEC.md §4.1).
    let (pam_files, pam_tree_sha256) = retain_and_hash_vendor_pam(base_root, &vendor_etc_dst)?;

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

    Ok(AgentFinalizeSummary {
        modules_dep_lines,
        tier3_modules,
        openzfs_version: audited.openzfs_version,
        zfs_features_count: audited.zfs_features_count,
        vendor_units_files: audited.vendor_units_files,
        vendor_units_symlinks: audited.vendor_units_symlinks,
        vendor_units_edges: audited.vendor_units_edges,
        vendor_generators_files: audited.vendor_generators_files,
        vendor_system_conf_files: audited.vendor_system_conf_files,
        vendor_system_preset_files: audited.vendor_system_preset_files,
        ld_so_cache_bytes: ld_cache_meta.len(),
        ld_so_cache_entries,
        ca_bundle_bytes: ca_meta.len(),
        vendor_passwd_entries,
        vendor_group_entries,
        pam_files,
        pam_tree_sha256,
    })
}

struct AuditedVendorSurface {
    openzfs_version: String,
    zfs_features_count: usize,
    vendor_units_files: usize,
    vendor_units_symlinks: usize,
    vendor_units_edges: usize,
    vendor_generators_files: usize,
    vendor_system_conf_files: usize,
    vendor_system_preset_files: usize,
}

fn verify_vendor_systemd_and_zfs_features(
    base_root: &Path,
    expected_kernel_release: &str,
    expected_openzfs_version: &str,
    expected_zfs_features_count: usize,
    vendor_baseline: &VendorUnitsBaseline,
) -> Result<AuditedVendorSurface> {
    for rel in STRIPPED_VENDOR_GENERATORS
        .iter()
        .chain(STRIPPED_VENDOR_PRESETS)
    {
        remove_if_exists(&base_root.join(rel))?;
    }
    let vendor_units = vendor_baseline.verify_dir(&base_root.join("usr/lib/systemd/system"))?;
    let vendor_generators_files = vendor_baseline
        .verify_generators_dir(&base_root.join("usr/lib/systemd/system-generators"))?;
    let vendor_system_conf_files = vendor_baseline
        .verify_system_conf_d_dir(&base_root.join("usr/lib/systemd/system.conf.d"))?;
    let vendor_system_preset_files = vendor_baseline
        .verify_system_preset_dir(&base_root.join("usr/lib/systemd/system-preset"))?;
    ensure_confined_subdir_absent_or_empty(
        base_root,
        &["usr", "local", "lib", "systemd", "system"],
    )?;
    ensure_confined_subdir_absent_or_empty(
        base_root,
        &["usr", "local", "lib", "systemd", "system-generators"],
    )?;
    ensure_confined_subdir_absent_or_empty(
        base_root,
        &["usr", "local", "lib", "systemd", "system.conf.d"],
    )?;
    ensure_confined_subdir_absent_or_empty(
        base_root,
        &["usr", "local", "lib", "systemd", "system-preset"],
    )?;

    let zfs_features_path = base_root.join("usr").join(ZFS_FEATURES_USR_REL);
    let zfs_features_bytes = fs::read(&zfs_features_path)
        .with_context(|| format!("reading {}", zfs_features_path.display()))?;
    let zfs_features: ZfsFeaturesManifest = serde_json::from_slice(&zfs_features_bytes)
        .context("parsing finalized /usr/share/loam/zfs-features.json")?;
    zfs_features.validate()?;
    ensure!(
        zfs_features.openzfs_version == expected_openzfs_version
            && zfs_features.kernel_release == expected_kernel_release
            && zfs_features.supported_rw_features.len() == expected_zfs_features_count,
        "finalized zfs-features.json identity mismatch"
    );

    // Assert zero Arch/vendor package ships our trusted base binaries or units (M2_SPEC §4.1, M3_SPEC §3.2).
    for reserved_bin in [
        "usr/bin/loam-switch",
        "usr/bin/loam-boot",
        "usr/lib/systemd/system-generators/loam-generator",
    ] {
        ensure!(
            matches!(
                fs::symlink_metadata(base_root.join(reserved_bin)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ),
            "Arch base unexpectedly shipped reserved binary '{reserved_bin}'"
        );
    }
    for reserved_unit in STATIC_TRUSTED_BASE_UNITS {
        let rel = format!("usr/lib/systemd/system/{reserved_unit}");
        ensure!(
            matches!(
                fs::symlink_metadata(base_root.join(&rel)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ),
            "Arch base unexpectedly shipped reserved trusted base unit '{rel}'"
        );
    }

    // Write /usr/share/loam/vendor-units-names.json for loam-generator and loam-switch (I3).
    let vendor_index = vendor_baseline.to_index()?;
    let vendor_index_dst = base_root.join("usr").join(VENDOR_UNITS_INDEX_USR_REL);
    if let Some(parent) = vendor_index_dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&vendor_index_dst, to_jcs_bytes(&vendor_index)?)
        .context("writing usr/share/loam/vendor-units-names.json")?;
    fs::set_permissions(&vendor_index_dst, fs::Permissions::from_mode(0o644))?;

    Ok(AuditedVendorSurface {
        openzfs_version: zfs_features.openzfs_version,
        zfs_features_count: zfs_features.supported_rw_features.len(),
        vendor_units_files: vendor_units.unit_files,
        vendor_units_symlinks: vendor_units.symlinks,
        vendor_units_edges: vendor_units.wants_or_requires_edges,
        vendor_generators_files,
        vendor_system_conf_files,
        vendor_system_preset_files,
    })
}

/// Validates and retains Arch vendor `/etc/pam.d/` and `/etc/security/`
/// (regular files only, zero symlinks, normalized modes `0644`/`0755`),
/// returning `(file_count, canonical_tree_sha256)` (`M2_SPEC.md` §4.1).
fn retain_and_hash_vendor_pam(base_root: &Path, vendor_etc_dst: &Path) -> Result<(usize, String)> {
    let systemd_user_pam = base_root.join("usr/lib/pam.d/systemd-user");
    let su_meta = fs::symlink_metadata(&systemd_user_pam)
        .context("missing vendor usr/lib/pam.d/systemd-user")?;
    ensure!(
        su_meta.file_type().is_file() && !su_meta.file_type().is_symlink(),
        "usr/lib/pam.d/systemd-user must be a regular file"
    );

    let mut manifest = BTreeMap::<String, serde_json::Value>::new();
    for subdir in ["pam.d", "security"] {
        let src_dir = base_root.join("etc").join(subdir);
        let dir_meta = fs::symlink_metadata(&src_dir)
            .with_context(|| format!("missing vendor etc/{subdir}"))?;
        ensure!(
            dir_meta.file_type().is_dir() && !dir_meta.file_type().is_symlink(),
            "vendor etc/{subdir} must be a real directory"
        );
        let dst_dir = vendor_etc_dst.join(subdir);
        fs::create_dir_all(&dst_dir)?;
        fs::set_permissions(&dst_dir, fs::Permissions::from_mode(0o755))?;

        let mut entries: Vec<_> = fs::read_dir(&src_dir)?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("reading vendor etc/{subdir}"))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let src_path = entry.path();
            let meta = fs::symlink_metadata(&src_path)
                .with_context(|| format!("lstat etc/{subdir}/{name}"))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                bail!("vendor etc/{subdir}/{name} must be a regular file (no symlinks or subdirs)");
            }
            let bytes =
                fs::read(&src_path).with_context(|| format!("reading etc/{subdir}/{name}"))?;
            let norm_mode = if (meta.permissions().mode() & 0o111) != 0 {
                0o755
            } else {
                0o644
            };
            let dst_path = dst_dir.join(&name);
            fs::write(&dst_path, &bytes)?;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(norm_mode))?;
            manifest.insert(
                format!("{subdir}/{name}"),
                serde_json::json!({
                    "mode": norm_mode,
                    "sha256": sha256_hex(&bytes),
                }),
            );
        }
    }

    for required in [
        "pam.d/system-login",
        "pam.d/system-auth",
        "security/limits.conf",
    ] {
        ensure!(
            manifest.contains_key(required),
            "retained vendor PAM closure missing required '{required}'"
        );
    }
    ensure!(
        manifest.len() >= 20,
        "unexpectedly small vendor PAM closure ({} files)",
        manifest.len()
    );
    let tree_sha = format!("sha256:{}", sha256_hex(&to_jcs_bytes(&manifest)?));
    Ok((manifest.len(), tree_sha))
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
