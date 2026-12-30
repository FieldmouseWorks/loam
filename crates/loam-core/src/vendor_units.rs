use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::seed::sha256_hex;

/// Reviewed baseline of Arch `/usr/lib/systemd/system` regular unit/conf files
/// (relpath -> SHA-256) and symlinks (`.wants/`, `.requires/`, aliases, masks).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VendorUnitsBaseline {
    pub format: u32,
    pub snapshot_date: String,
    pub files: BTreeMap<String, String>,
    pub symlinks: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VendorUnitsSummary {
    pub unit_files: usize,
    pub symlinks: usize,
    pub wants_or_requires_edges: usize,
}

impl VendorUnitsBaseline {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == 1,
            "unsupported vendor-units baseline format {}",
            self.format
        );
        ensure!(
            !self.snapshot_date.is_empty(),
            "vendor-units baseline snapshot_date must not be empty"
        );
        ensure!(
            !self.files.is_empty(),
            "vendor-units baseline files map must not be empty"
        );
        for (rel, sha) in &self.files {
            ensure!(
                !rel.is_empty() && !rel.starts_with('/') && !rel.contains(".."),
                "unsafe path '{rel}' in vendor-units baseline"
            );
            ensure!(
                sha.len() == 64
                    && sha
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid sha256 '{sha}' for vendor unit '{rel}'"
            );
        }
        Ok(())
    }

    pub fn verify_dir(&self, system_dir: &Path) -> Result<VendorUnitsSummary> {
        self.validate()?;
        ensure!(
            system_dir.is_dir(),
            "vendor systemd unit directory missing at {}",
            system_dir.display()
        );
        let mut actual_files = BTreeMap::new();
        let mut actual_symlinks = BTreeMap::new();
        collect_dir(
            system_dir,
            system_dir,
            &mut actual_files,
            &mut actual_symlinks,
        )?;
        diff_vendor_units(self, &actual_files, &actual_symlinks)
    }
}

pub fn diff_vendor_units(
    expected: &VendorUnitsBaseline,
    actual_files: &BTreeMap<String, String>,
    actual_symlinks: &BTreeMap<String, String>,
) -> Result<VendorUnitsSummary> {
    let mut violations = Vec::new();

    for (path, actual_sha) in actual_files {
        match expected.files.get(path) {
            None => violations.push(format!("unreviewed vendor unit file: {path}")),
            Some(exp_sha) if exp_sha != actual_sha => violations.push(format!(
                "mutated vendor unit file: {path} (expected {exp_sha}, got {actual_sha})"
            )),
            Some(_) => {}
        }
    }
    for path in expected.files.keys() {
        if !actual_files.contains_key(path) {
            violations.push(format!("missing baseline vendor unit file: {path}"));
        }
    }

    for (path, actual_target) in actual_symlinks {
        match expected.symlinks.get(path) {
            None => violations.push(format!(
                "unreviewed vendor systemd symlink/edge: {path} -> {actual_target}"
            )),
            Some(exp_target) if exp_target != actual_target => violations.push(format!(
                "mutated vendor systemd symlink/edge: {path} (expected -> {exp_target}, got -> {actual_target})"
            )),
            Some(_) => {}
        }
    }
    for path in expected.symlinks.keys() {
        if !actual_symlinks.contains_key(path) {
            violations.push(format!("missing baseline vendor systemd symlink: {path}"));
        }
    }

    if !violations.is_empty() {
        let preview = violations
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        bail!(
            "vendor-units baseline verification failed with {} violation(s): {preview}",
            violations.len()
        );
    }

    let wants_or_requires_edges = actual_symlinks
        .keys()
        .filter(|k| k.contains(".wants/") || k.contains(".requires/"))
        .count();

    Ok(VendorUnitsSummary {
        unit_files: actual_files.len(),
        symlinks: actual_symlinks.len(),
        wants_or_requires_edges,
    })
}

fn collect_dir(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<String, String>,
    symlinks: &mut BTreeMap<String, String>,
) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .context("stripping vendor unit root")?
            .to_string_lossy()
            .into_owned();
        let meta =
            fs::symlink_metadata(&path).with_context(|| format!("lstat {}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&path)
                .with_context(|| format!("readlink {}", path.display()))?
                .to_string_lossy()
                .into_owned();
            symlinks.insert(rel, target);
        } else if ft.is_dir() {
            collect_dir(root, &path, files, symlinks)?;
        } else if ft.is_file() {
            let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            files.insert(rel, sha256_hex(&bytes));
        } else {
            bail!("unsupported file type in vendor systemd dir at '{rel}'");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_baseline() -> VendorUnitsBaseline {
        let mut files = BTreeMap::new();
        files.insert("multi-user.target".into(), "a".repeat(64));
        let mut symlinks = BTreeMap::new();
        symlinks.insert(
            "multi-user.target.wants/systemd-user-sessions.service".into(),
            "../systemd-user-sessions.service".into(),
        );
        VendorUnitsBaseline {
            format: 1,
            snapshot_date: "2026-12-28".into(),
            files,
            symlinks,
        }
    }

    #[test]
    fn vendor_baseline_accepts_exact_match_and_rejects_unreviewed_or_mutated() {
        let base = sample_baseline();
        let summary = diff_vendor_units(&base, &base.files, &base.symlinks).unwrap();
        assert_eq!(summary.unit_files, 1);
        assert_eq!(summary.symlinks, 1);
        assert_eq!(summary.wants_or_requires_edges, 1);

        // Added unreviewed unit file.
        let mut extra_file = base.files.clone();
        extra_file.insert("surprise.service".into(), "b".repeat(64));
        assert!(diff_vendor_units(&base, &extra_file, &base.symlinks).is_err());

        // Mutated unit digest.
        let mut mutated_file = base.files.clone();
        mutated_file.insert("multi-user.target".into(), "c".repeat(64));
        assert!(diff_vendor_units(&base, &mutated_file, &base.symlinks).is_err());

        // Added unreviewed .wants/ symlink edge.
        let mut extra_edge = base.symlinks.clone();
        extra_edge.insert(
            "multi-user.target.wants/sshd.service".into(),
            "../sshd.service".into(),
        );
        assert!(diff_vendor_units(&base, &base.files, &extra_edge).is_err());

        // Mutated symlink target (e.g., changed mask/alias).
        let mut bad_target = base.symlinks.clone();
        bad_target.insert(
            "multi-user.target.wants/systemd-user-sessions.service".into(),
            "/dev/null".into(),
        );
        assert!(diff_vendor_units(&base, &base.files, &bad_target).is_err());
    }
}
