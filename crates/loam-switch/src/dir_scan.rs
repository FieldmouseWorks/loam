//! Full §4.2 higher-priority/drop-in/generator directory scan and §5.2
//! Stage A / Stage B generator output tree verification (`M2_SPEC.md` §4.2 &
//! §5.2, `R3-12`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsFd;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use loam_core::durable::read_confined_file_checked;
use loam_core::manifests::{
    BootSelection, TRIAL_DEADLINE_DROPIN_DIR, TRIAL_DEADLINE_DROPIN_FILENAME, TrustedInitrdProbe,
    WATCHDOG_SYSTEM_CONF_FILENAME, is_reserved_recovery_name,
};
use loam_core::seed::sha256_hex;
use loam_core::systemd::validate_systemd_unit_name;
use loam_core::units_manifest::{
    GENERATOR_MARKER_FILENAME, GENERATOR_MARKER_SCHEMA, GeneratorCompletionMarker,
    RenderedGeneratorTree,
};
use loam_core::vendor_units::VendorUnitsIndex;
use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

/// Higher-priority unit, drop-in, control, attached, and generator directories
/// that must remain absent or completely empty (`M2_SPEC.md` §4.2 item 5).
const STRICTLY_EMPTY_SYSTEMD_DIRS: &[&str] = &[
    "etc/systemd/system.control",
    "run/systemd/system.control",
    "etc/systemd/system",
    "etc/systemd/system.attached",
    "run/systemd/system.attached",
    "etc/systemd/system-generators",
    "run/systemd/system-generators",
    "usr/local/lib/systemd/system-generators",
    "usr/local/lib/systemd/system",
    "etc/systemd/system-preset",
    "etc/systemd/system.conf.d",
    "etc/systemd/logind.conf.d",
];

const FORBIDDEN_SYSTEMD_FILES: &[&str] = &["etc/systemd/system.conf", "etc/systemd/logind.conf"];

pub struct ScanOptions<'a> {
    pub fs_root: &'a Path,
    pub boot_selection: BootSelection,
    pub boot_critical_masks: &'a [String],
    pub trusted_initrd_probe: Option<&'a TrustedInitrdProbe>,
    pub watchdog_system_conf_sha256: Option<&'a str>,
    pub trial_deadline_dropin_sha256: Option<&'a str>,
    pub allowed_transient_units: &'a BTreeSet<String>,
    pub require_root_owned: bool,
}

#[derive(Debug, Default)]
struct WalkedTree {
    files: BTreeMap<String, String>,
    symlinks: BTreeMap<String, String>,
    dirs: BTreeSet<String>,
}

/// Executes the complete §4.2 higher-priority, hierarchical drop-in, and
/// competing-generator scan relative to `opts.fs_root`.
pub fn scan_systemd_override_dirs(opts: &ScanOptions<'_>) -> Result<()> {
    for rel in STRICTLY_EMPTY_SYSTEMD_DIRS {
        ensure_absent_or_empty_dir(opts.fs_root, rel)?;
    }
    for rel in FORBIDDEN_SYSTEMD_FILES {
        let full = opts.fs_root.join(rel);
        match fs::symlink_metadata(&full) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => bail!("forbidden systemd config override present at '/{rel}'"),
            Err(e) => return Err(e).with_context(|| format!("lstat '/{rel}'")),
        }
    }

    scan_transient_dir(opts)?;
    scan_run_system_conf_d(opts)?;
    scan_run_systemd_system(opts)?;
    Ok(())
}

fn scan_run_system_conf_d(opts: &ScanOptions<'_>) -> Result<()> {
    let rel = "run/systemd/system.conf.d";
    let Some(expected_sha) = opts.watchdog_system_conf_sha256 else {
        return ensure_absent_or_empty_dir(opts.fs_root, rel);
    };
    let full = opts.fs_root.join(rel);
    let meta = fs::symlink_metadata(&full)
        .with_context(|| format!("lstat '/{rel}' (expected {WATCHDOG_SYSTEM_CONF_FILENAME})"))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.file_type().is_dir(),
        "'/{rel}' must be a real directory"
    );
    let walked = walk_tree_strict(&full, rel, opts.require_root_owned)?;
    ensure!(
        walked.dirs.is_empty() && walked.symlinks.is_empty(),
        "unexpected subdir or symlink inside '/{rel}'"
    );
    ensure!(
        walked.files.len() == 1
            && walked
                .files
                .get(WATCHDOG_SYSTEM_CONF_FILENAME)
                .is_some_and(|sha| sha == expected_sha),
        "'/{rel}' must contain only '{WATCHDOG_SYSTEM_CONF_FILENAME}' matching expected sha256 {expected_sha}, got {:?}",
        walked.files
    );
    Ok(())
}

pub struct GeneratorVerifyExpected<'a> {
    pub seed_sha256: &'a str,
    pub config_verity_digest: &'a str,
    pub apps_verity_digest: &'a str,
    pub tree: &'a RenderedGeneratorTree,
    pub require_root_owned: bool,
}

/// Stage B verification over all three shared generator output directories
/// (`/run/systemd/generator.early`, `/run/systemd/generator`,
/// `/run/systemd/generator.late`) plus `.loam-generator-complete.json`
/// (`M2_SPEC.md` §5.2, `R3-12`).
pub fn verify_generator_dirs_stage_b(
    fs_root: &Path,
    expected: &GeneratorVerifyExpected<'_>,
    vendor: &VendorUnitsIndex,
) -> Result<GeneratorCompletionMarker> {
    let normal_root = fs_root.join("run/systemd/generator");
    let marker = verify_completion_marker(&normal_root, expected)?;

    verify_normal_generator_tree(
        &normal_root,
        expected.tree,
        &vendor.generator_allowlist.normal,
        expected.require_root_owned,
    )?;
    verify_vendor_only_generator_dir(
        &fs_root.join("run/systemd/generator.early"),
        "run/systemd/generator.early",
        &vendor.generator_allowlist.early,
        expected.require_root_owned,
    )?;
    verify_vendor_only_generator_dir(
        &fs_root.join("run/systemd/generator.late"),
        "run/systemd/generator.late",
        &vendor.generator_allowlist.late,
        expected.require_root_owned,
    )?;

    Ok(marker)
}

/// Stage A verification over a private `0700` preflight generator directory
/// triple `(normal_dir, early_dir, late_dir)` (`M2_SPEC.md` §5.2).
pub fn verify_private_generator_dirs_stage_a(
    normal_dir: &Path,
    early_dir: &Path,
    late_dir: &Path,
    expected: &GeneratorVerifyExpected<'_>,
) -> Result<GeneratorCompletionMarker> {
    let marker = verify_completion_marker(normal_dir, expected)?;
    let empty_allowlist = BTreeMap::new();
    verify_normal_generator_tree(
        normal_dir,
        expected.tree,
        &empty_allowlist,
        expected.require_root_owned,
    )?;
    verify_vendor_only_generator_dir(
        early_dir,
        "private/early",
        &empty_allowlist,
        expected.require_root_owned,
    )?;
    verify_vendor_only_generator_dir(
        late_dir,
        "private/late",
        &empty_allowlist,
        expected.require_root_owned,
    )?;
    Ok(marker)
}

fn verify_completion_marker(
    normal_dir: &Path,
    expected: &GeneratorVerifyExpected<'_>,
) -> Result<GeneratorCompletionMarker> {
    let marker_bytes = read_confined_file_checked(
        normal_dir,
        Path::new(GENERATOR_MARKER_FILENAME),
        expected.require_root_owned,
        false,
    )?
    .with_context(|| {
        format!(
            "missing '{GENERATOR_MARKER_FILENAME}' in '{}'",
            normal_dir.display()
        )
    })?;
    let marker: GeneratorCompletionMarker =
        serde_json::from_slice(&marker_bytes).context("parsing .loam-generator-complete.json")?;
    ensure!(
        marker.schema == GENERATOR_MARKER_SCHEMA,
        "unsupported generator completion marker schema {}",
        marker.schema
    );
    ensure!(
        marker.seed_sha256 == expected.seed_sha256,
        "generator marker seed_sha256 '{}' != expected '{}'",
        marker.seed_sha256,
        expected.seed_sha256
    );
    ensure!(
        marker.config_verity_digest == expected.config_verity_digest,
        "generator marker config_verity_digest '{}' != expected '{}'",
        marker.config_verity_digest,
        expected.config_verity_digest
    );
    ensure!(
        marker.apps_verity_digest == expected.apps_verity_digest,
        "generator marker apps_verity_digest '{}' != expected '{}'",
        marker.apps_verity_digest,
        expected.apps_verity_digest
    );
    let expected_hashes = expected.tree.file_sha256_map();
    ensure!(
        marker.files == expected_hashes,
        "generator marker files map does not match expected rendered tree"
    );
    ensure!(
        marker.symlinks == expected.tree.symlinks,
        "generator marker symlinks map does not match expected rendered tree"
    );
    Ok(marker)
}

fn verify_normal_generator_tree(
    normal_dir: &Path,
    expected_tree: &RenderedGeneratorTree,
    allowlist_normal: &BTreeMap<String, String>,
    require_root_owned: bool,
) -> Result<()> {
    let walked = walk_tree_strict(normal_dir, "run/systemd/generator", require_root_owned)?;
    for dir in &walked.dirs {
        ensure!(
            !dir.ends_with(".d") && !dir.split('/').any(|seg| seg.ends_with(".d")),
            "forbidden drop-in directory '/run/systemd/generator/{dir}'"
        );
    }

    let expected_hashes = expected_tree.file_sha256_map();
    for (rel, actual_sha) in &walked.files {
        if rel == GENERATOR_MARKER_FILENAME {
            continue;
        }
        match expected_hashes.get(rel) {
            Some(exp) if exp == actual_sha => {}
            Some(exp) => bail!(
                "generated unit '/run/systemd/generator/{rel}' sha256 mismatch (expected {exp}, got {actual_sha})"
            ),
            None => bail!("unexpected file '/run/systemd/generator/{rel}'"),
        }
    }
    for exp_rel in expected_hashes.keys() {
        ensure!(
            walked.files.contains_key(exp_rel),
            "missing expected generated unit '/run/systemd/generator/{exp_rel}'"
        );
    }

    for (rel, actual_target) in &walked.symlinks {
        if let Some(exp_target) = expected_tree.symlinks.get(rel) {
            ensure!(
                exp_target == actual_target,
                "generated symlink '/run/systemd/generator/{rel}' target mismatch (expected '{exp_target}', got '{actual_target}')"
            );
        } else if let Some(allowed_target) = allowlist_normal.get(rel) {
            ensure!(
                allowed_target == actual_target,
                "vendor generator symlink '/run/systemd/generator/{rel}' target mismatch (expected '{allowed_target}', got '{actual_target}')"
            );
        } else {
            bail!(
                "unreviewed symlink '/run/systemd/generator/{rel}' -> '{actual_target}' not in expected tree or generator_allowlist.normal"
            );
        }
    }
    for exp_rel in expected_tree.symlinks.keys() {
        ensure!(
            walked.symlinks.contains_key(exp_rel),
            "missing expected generated symlink '/run/systemd/generator/{exp_rel}'"
        );
    }
    Ok(())
}

fn verify_vendor_only_generator_dir(
    dir: &Path,
    label: &str,
    allowlist: &BTreeMap<String, String>,
    require_root_owned: bool,
) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(m) if m.file_type().is_symlink() => {
            bail!("generator directory '/{label}' must not be a symlink");
        }
        Ok(m) if !m.file_type().is_dir() => {
            bail!("generator directory '/{label}' is not a directory");
        }
        Ok(_) => {}
        Err(e) => return Err(e).with_context(|| format!("lstat '/{label}'")),
    }

    let walked = walk_tree_strict(dir, label, require_root_owned)?;
    for d in &walked.dirs {
        ensure!(
            !d.ends_with(".d") && !d.split('/').any(|seg| seg.ends_with(".d")),
            "forbidden drop-in directory '/{label}/{d}'"
        );
    }
    if let Some((rel, _)) = walked.files.iter().next() {
        bail!("unexpected file '/{label}/{rel}' in generator directory");
    }
    for (rel, actual_target) in &walked.symlinks {
        match allowlist.get(rel) {
            Some(exp_target) if exp_target == actual_target => {}
            Some(exp_target) => bail!(
                "generator symlink '/{label}/{rel}' target mismatch (expected '{exp_target}', got '{actual_target}')"
            ),
            None => bail!("unreviewed symlink '/{label}/{rel}' -> '{actual_target}' in '/{label}'"),
        }
    }
    Ok(())
}

fn ensure_absent_or_empty_dir(fs_root: &Path, rel: &str) -> Result<()> {
    let full = fs_root.join(rel);
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(m) if m.file_type().is_symlink() => {
            bail!("systemd override path '/{rel}' must not be a symlink");
        }
        Ok(m) if !m.file_type().is_dir() => {
            bail!("systemd override path '/{rel}' is not a directory");
        }
        Ok(_) => {}
        Err(e) => return Err(e).with_context(|| format!("lstat '/{rel}'")),
    }
    let dir_fd = openat(
        CWD,
        &full,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening '/{rel}' with O_NOFOLLOW"))?;
    let st = fstat(dir_fd.as_fd()).with_context(|| format!("fstat '/{rel}'"))?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::Directory,
        "'/{rel}' is not a directory"
    );
    if let Some(entry) = fs::read_dir(&full)
        .with_context(|| format!("reading '/{rel}'"))?
        .next()
    {
        let entry = entry?;
        bail!(
            "forbidden systemd override entry '/{rel}/{}'",
            entry.file_name().to_string_lossy()
        );
    }
    Ok(())
}

fn scan_transient_dir(opts: &ScanOptions<'_>) -> Result<()> {
    let rel = "run/systemd/transient";
    let full = opts.fs_root.join(rel);
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(m) if m.file_type().is_symlink() => {
            bail!("'/{rel}' must not be a symlink");
        }
        Ok(m) if !m.file_type().is_dir() => {
            bail!("'/{rel}' is not a directory");
        }
        Ok(_) => {}
        Err(e) => return Err(e).with_context(|| format!("lstat '/{rel}'")),
    }
    let walked = walk_tree_strict(&full, rel, opts.require_root_owned)?;
    if let Some(d) = walked.dirs.iter().next() {
        bail!("forbidden subdirectory/drop-in '/{rel}/{d}'");
    }
    if let Some((s, t)) = walked.symlinks.iter().next() {
        bail!("forbidden symlink '/{rel}/{s}' -> '{t}'");
    }
    for file_rel in walked.files.keys() {
        ensure!(
            opts.allowed_transient_units.contains(file_rel),
            "unexpected transient unit '/{rel}/{file_rel}'"
        );
    }
    Ok(())
}

fn scan_run_systemd_system(opts: &ScanOptions<'_>) -> Result<()> {
    let rel = "run/systemd/system";
    let full = opts.fs_root.join(rel);
    let meta = fs::symlink_metadata(&full)
        .with_context(|| format!("lstat '/{rel}' (pre-PID-1 masks missing)"))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.file_type().is_dir(),
        "'/{rel}' must be a real directory"
    );

    let walked = walk_tree_strict(&full, rel, opts.require_root_owned)?;

    let mut allowed_symlinks: BTreeMap<String, String> = BTreeMap::new();
    for mask in opts.boot_critical_masks {
        allowed_symlinks.insert(mask.clone(), "/dev/null".to_string());
    }
    let mut allowed_files: BTreeMap<String, String> = BTreeMap::new();
    let mut allowed_dirs: BTreeSet<String> = BTreeSet::new();

    if opts.boot_selection == BootSelection::PendingTrial
        && let Some(dropin_sha) = opts.trial_deadline_dropin_sha256
    {
        allowed_dirs.insert(TRIAL_DEADLINE_DROPIN_DIR.to_string());
        allowed_files.insert(
            format!("{TRIAL_DEADLINE_DROPIN_DIR}/{TRIAL_DEADLINE_DROPIN_FILENAME}"),
            dropin_sha.to_string(),
        );
    }

    for d in &walked.dirs {
        if !allowed_dirs.contains(d) {
            ensure!(
                !d.ends_with(".d") && !d.split('/').any(|seg| seg.ends_with(".d")),
                "forbidden drop-in directory '/{rel}/{d}'"
            );
        }
    }

    if let Some(probe) = opts.trusted_initrd_probe {
        validate_systemd_unit_name(&probe.unit_name)
            .context("invalid trusted_initrd_probe.unit_name")?;
        ensure!(
            probe.unit_name.ends_with(".service"),
            "trusted_initrd_probe '{}' must be a .service unit",
            probe.unit_name
        );
        ensure!(
            !is_reserved_recovery_name(&probe.unit_name),
            "trusted_initrd_probe '{}' collides with reserved recovery prefix",
            probe.unit_name
        );
        allowed_files.insert(probe.unit_name.clone(), probe.unit_sha256.clone());
        let wants_dir = if probe.wanted_by_basic {
            "basic.target.wants"
        } else {
            "multi-user.target.wants"
        };
        allowed_dirs.insert(wants_dir.to_string());
        allowed_symlinks.insert(
            format!("{wants_dir}/{}", probe.unit_name),
            format!("../{}", probe.unit_name),
        );
    }

    for d in &walked.dirs {
        ensure!(
            allowed_dirs.contains(d),
            "unexpected subdirectory '/{rel}/{d}'"
        );
    }
    for (f, sha) in &walked.files {
        match allowed_files.get(f) {
            Some(exp) if exp == sha => {}
            Some(exp) => bail!("file '/{rel}/{f}' sha256 mismatch (expected {exp}, got {sha})"),
            None => bail!("unexpected unit file '/{rel}/{f}'"),
        }
    }
    for exp_f in allowed_files.keys() {
        ensure!(
            walked.files.contains_key(exp_f),
            "missing expected trusted initrd probe unit '/{rel}/{exp_f}'"
        );
    }
    for (s, target) in &walked.symlinks {
        match allowed_symlinks.get(s) {
            Some(exp) if exp == target => {}
            Some(exp) => {
                bail!("symlink '/{rel}/{s}' target mismatch (expected '{exp}', got '{target}')")
            }
            None => bail!("unexpected symlink '/{rel}/{s}' -> '{target}'"),
        }
    }
    for exp_s in allowed_symlinks.keys() {
        ensure!(
            walked.symlinks.contains_key(exp_s),
            "missing expected pre-PID-1 mask or probe symlink '/{rel}/{exp_s}'"
        );
    }
    Ok(())
}

fn walk_tree_strict(root: &Path, label: &str, require_root_owned: bool) -> Result<WalkedTree> {
    let mut out = WalkedTree::default();
    walk_recursive(root, root, label, require_root_owned, &mut out)?;
    Ok(out)
}

fn walk_recursive(
    root: &Path,
    dir: &Path,
    label: &str,
    require_root_owned: bool,
    out: &mut WalkedTree,
) -> Result<()> {
    let dir_fd = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening dir '{}' without following symlinks", dir.display()))?;
    let st = fstat(dir_fd.as_fd()).context("fstat walked dir")?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::Directory,
        "walked path '{}' is not a directory",
        dir.display()
    );
    if require_root_owned {
        ensure!(
            st.st_uid == 0 && (st.st_mode & 0o022) == 0,
            "directory '{}' must be root-owned and non-group/world-writable",
            dir.display()
        );
    }

    for entry in fs::read_dir(dir).with_context(|| format!("reading '{}'", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .context("stripping walk root")?
            .to_string_lossy()
            .into_owned();
        let meta =
            fs::symlink_metadata(&path).with_context(|| format!("lstat '/{label}/{rel}'"))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&path)
                .with_context(|| format!("readlink '/{label}/{rel}'"))?
                .to_string_lossy()
                .into_owned();
            out.symlinks.insert(rel, target);
        } else if ft.is_dir() {
            out.dirs.insert(rel);
            walk_recursive(root, &path, label, require_root_owned, out)?;
        } else if ft.is_file() {
            let bytes =
                read_confined_file_checked(root, Path::new(&rel), require_root_owned, false)?
                    .with_context(|| format!("missing walked file '/{label}/{rel}'"))?;
            out.files.insert(rel, sha256_hex(&bytes));
        } else {
            bail!("unsupported special file at '/{label}/{rel}'");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use loam_core::jcs::to_jcs_bytes;
    use loam_core::vendor_units::{GeneratorAllowlist, VENDOR_UNITS_INDEX_SCHEMA};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            let base = if Path::new("/data/scratch/loam-m1").is_dir() {
                PathBuf::from("/data/scratch/loam-m1/tmp")
            } else {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-switch-test-tmp")
            };
            fs::create_dir_all(&base).unwrap();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = base.join(format!("scan-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn seed_valid_run_masks(root: &Path, masks: &[String]) {
        let run_sys = root.join("run/systemd/system");
        fs::create_dir_all(&run_sys).unwrap();
        for m in masks {
            symlink("/dev/null", run_sys.join(m)).unwrap();
        }
    }

    #[test]
    fn override_scan_rejects_etc_unit_hierarchical_dropin_and_rogue_generator() {
        let masks = vec!["systemd-sysusers.service".to_string()];
        let empty_tx = BTreeSet::new();

        // Clean baseline passes.
        let r_ok_dir = TestDir::new("ok");
        let r_ok = r_ok_dir.path();
        seed_valid_run_masks(r_ok, &masks);
        fs::create_dir_all(r_ok.join("etc/systemd/system")).unwrap();
        let opts = ScanOptions {
            fs_root: r_ok,
            boot_selection: BootSelection::Confirmed,
            boot_critical_masks: &masks,
            trusted_initrd_probe: None,
            watchdog_system_conf_sha256: None,
            trial_deadline_dropin_sha256: None,
            allowed_transient_units: &empty_tx,
            require_root_owned: false,
        };
        scan_systemd_override_dirs(&opts).expect("clean layout should pass");

        // M3 watchdog conf in /run/systemd/system.conf.d must match boot-context sha256.
        let wdt_text = loam_core::manifests::render_watchdog_system_conf("/dev/watchdog1", 30);
        let wdt_sha = sha256_hex(wdt_text.as_bytes());
        fs::create_dir_all(r_ok.join("run/systemd/system.conf.d")).unwrap();
        fs::write(
            r_ok.join("run/systemd/system.conf.d/10-loam-watchdog.conf"),
            wdt_text.as_bytes(),
        )
        .unwrap();
        assert!(
            scan_systemd_override_dirs(&opts).is_err(),
            "unexpected watchdog conf must fail when boot_ctx.watchdog is None"
        );
        let opts_wdt = ScanOptions {
            watchdog_system_conf_sha256: Some(&wdt_sha),
            ..opts
        };
        scan_systemd_override_dirs(&opts_wdt).expect("matching watchdog conf must pass");

        // M3 trial deadline drop-in allowed ONLY on PendingTrial with exact sha256.
        let dl_text = loam_core::manifests::render_trial_deadline_dropin(30);
        let dl_sha = sha256_hex(dl_text.as_bytes());
        fs::create_dir_all(r_ok.join("run/systemd/system/loam-trial-watchdog.timer.d")).unwrap();
        fs::write(
            r_ok.join("run/systemd/system/loam-trial-watchdog.timer.d/10-deadline.conf"),
            dl_text.as_bytes(),
        )
        .unwrap();
        assert!(
            scan_systemd_override_dirs(&opts_wdt).is_err(),
            "trial deadline drop-in must be rejected on Confirmed boot"
        );
        let opts_trial = ScanOptions {
            boot_selection: BootSelection::PendingTrial,
            trial_deadline_dropin_sha256: Some(&dl_sha),
            ..opts_wdt
        };
        scan_systemd_override_dirs(&opts_trial)
            .expect("matching trial deadline drop-in must pass on PendingTrial");
        fs::remove_dir_all(r_ok.join("run/systemd/system/loam-trial-watchdog.timer.d")).unwrap();
        fs::remove_dir_all(r_ok.join("run/systemd/system.conf.d")).unwrap();

        // Rogue /etc/systemd/system unit rejected.
        fs::write(r_ok.join("etc/systemd/system/m1-probe.service"), b"rogue").unwrap();
        assert!(scan_systemd_override_dirs(&opts).is_err());
        fs::remove_file(r_ok.join("etc/systemd/system/m1-probe.service")).unwrap();

        // Hierarchical drop-in /run/systemd/system/loam-.service.d rejected.
        fs::create_dir_all(r_ok.join("run/systemd/system/loam-.service.d")).unwrap();
        assert!(scan_systemd_override_dirs(&opts).is_err());
        fs::remove_dir(r_ok.join("run/systemd/system/loam-.service.d")).unwrap();

        // Competing generator in /run/systemd/system-generators rejected.
        fs::create_dir_all(r_ok.join("run/systemd/system-generators")).unwrap();
        fs::write(
            r_ok.join("run/systemd/system-generators/evil"),
            b"#!/bin/sh",
        )
        .unwrap();
        assert!(scan_systemd_override_dirs(&opts).is_err());
    }

    #[test]
    fn generator_stage_b_allows_reviewed_getty_link_and_rejects_generator_late_injection() {
        let root_dir = TestDir::new("gen-stage-b");
        let root = root_dir.path();
        let gen_dir = root.join("run/systemd/generator");
        fs::create_dir_all(gen_dir.join("multi-user.target.wants")).unwrap();
        fs::create_dir_all(gen_dir.join("getty.target.wants")).unwrap();
        fs::create_dir_all(root.join("run/systemd/generator.early")).unwrap();
        fs::create_dir_all(root.join("run/systemd/generator.late")).unwrap();

        let unit_body = "[Unit]\nDescription=Probe\n".to_string();
        fs::write(gen_dir.join("m1-probe.service"), &unit_body).unwrap();
        symlink(
            "../m1-probe.service",
            gen_dir.join("multi-user.target.wants/m1-probe.service"),
        )
        .unwrap();
        // Reviewed systemd-getty-generator link in generator_allowlist.normal.
        symlink(
            "/usr/lib/systemd/system/serial-getty@.service",
            gen_dir.join("getty.target.wants/serial-getty@ttyS0.service"),
        )
        .unwrap();

        let tree = RenderedGeneratorTree {
            files: BTreeMap::from([("m1-probe.service".to_string(), unit_body)]),
            symlinks: BTreeMap::from([(
                "multi-user.target.wants/m1-probe.service".to_string(),
                "../m1-probe.service".to_string(),
            )]),
        };
        let seed_sha = "1".repeat(64);
        let cfg_dig = format!("fsverity-sha256:{}", "2".repeat(64));
        let apps_dig = format!("fsverity-sha256:{}", "3".repeat(64));
        let marker = GeneratorCompletionMarker {
            schema: GENERATOR_MARKER_SCHEMA,
            generation_dir: format!("/run/loam/generations/{seed_sha}"),
            seed_sha256: seed_sha.clone(),
            config_verity_digest: cfg_dig.clone(),
            apps_verity_digest: apps_dig.clone(),
            files: tree.file_sha256_map(),
            symlinks: tree.symlinks.clone(),
        };
        fs::write(
            gen_dir.join(GENERATOR_MARKER_FILENAME),
            to_jcs_bytes(&marker).unwrap(),
        )
        .unwrap();

        let vendor = VendorUnitsIndex {
            schema: VENDOR_UNITS_INDEX_SCHEMA,
            vendor_unit_names: BTreeSet::from(["multi-user.target".to_string()]),
            allowed_vendor_edges: BTreeSet::from(["multi-user.target".to_string()]),
            vendor_aliases: BTreeMap::new(),
            generator_allowlist: GeneratorAllowlist {
                early: BTreeMap::new(),
                normal: BTreeMap::from([(
                    "getty.target.wants/serial-getty@ttyS0.service".to_string(),
                    "/usr/lib/systemd/system/serial-getty@.service".to_string(),
                )]),
                late: BTreeMap::new(),
            },
        };

        let expected = GeneratorVerifyExpected {
            seed_sha256: &seed_sha,
            config_verity_digest: &cfg_dig,
            apps_verity_digest: &apps_dig,
            tree: &tree,
            require_root_owned: false,
        };
        verify_generator_dirs_stage_b(root, &expected, &vendor)
            .expect("reviewed getty link should pass Stage B");

        // Unreviewed symlink in /run/systemd/generator.late must be rejected (R3-12).
        fs::create_dir_all(root.join("run/systemd/generator.late/multi-user.target.wants"))
            .unwrap();
        symlink(
            "/usr/lib/systemd/system/auditd.service",
            root.join("run/systemd/generator.late/multi-user.target.wants/auditd.service"),
        )
        .unwrap();
        assert!(verify_generator_dirs_stage_b(root, &expected, &vendor).is_err());
    }
}
