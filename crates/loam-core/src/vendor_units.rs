use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::manifests::is_reserved_recovery_name;
use crate::seed::sha256_hex;

pub const VENDOR_UNITS_INDEX_SCHEMA: u32 = 1;
pub const VENDOR_UNITS_INDEX_USR_REL: &str = "share/loam/vendor-units-names.json";

pub const FORBIDDEN_RESIDUALS: &[&str] = &[
    "etc/pacman.d/gnupg",
    "var/cache/pacman/pkg",
    "etc/machine-id",
    "var/lib/systemd/random-seed",
    "etc/systemd/system",
];

/// Validates that a list of observed relative paths in a finalized rootfs
/// contains zero forbidden residuals (pacman gnupg trust store, pacman pkg
/// cache, `/etc/machine-id`, systemd random seed, undeclared
/// `/etc/systemd/system` links, or generated `etc/ssh/ssh_host_*` keys).
pub fn check_forbidden_residual_paths<S: AsRef<str>>(rel_paths: &[S]) -> Result<()> {
    let mut violations = Vec::new();
    for raw in rel_paths {
        let rel = raw.as_ref().trim_start_matches('/');
        for forbidden in FORBIDDEN_RESIDUALS {
            if rel == *forbidden || rel.starts_with(&format!("{forbidden}/")) {
                violations.push(format!("forbidden residual '{rel}'"));
            }
        }
        if let Some(fname) = rel.strip_prefix("etc/ssh/")
            && fname.starts_with("ssh_host_")
        {
            violations.push(format!("residual SSH host key '{rel}'"));
        }
    }
    ensure!(
        violations.is_empty(),
        "post-finalization residual check failed: {}",
        violations.join("; ")
    );
    Ok(())
}

/// Inspects a finalized rootfs directory on disk using `symlink_metadata` (so
/// even dangling symlinks at forbidden paths are rejected).
pub fn validate_no_forbidden_residuals(base_root: &Path) -> Result<()> {
    let mut found = Vec::new();
    for rel in FORBIDDEN_RESIDUALS {
        match fs::symlink_metadata(base_root.join(rel)) {
            Ok(_) => found.push((*rel).to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("lstat forbidden residual path '{rel}'"));
            }
        }
    }
    let ssh_dir = base_root.join("etc/ssh");
    match fs::symlink_metadata(&ssh_dir) {
        Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {
            for entry in fs::read_dir(&ssh_dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("ssh_host_") {
                    found.push(format!("etc/ssh/{name}"));
                }
            }
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            found.push("etc/ssh/ssh_host_symlink_escape".to_string());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("lstat {}", ssh_dir.display())),
    }
    check_forbidden_residual_paths(&found)
}

/// Reviewed entries emitted by vendor systemd generators across all three
/// systemd generator output directories (`M2_SPEC.md` §5.2, `R3-12`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratorAllowlist {
    #[serde(default)]
    pub early: BTreeMap<String, String>,
    #[serde(default)]
    pub normal: BTreeMap<String, String>,
    #[serde(default)]
    pub late: BTreeMap<String, String>,
}

/// Runtime JSON index written into `/usr/share/loam/vendor-units-names.json`
/// inside finalized `base` for `loam-generator` and `loam-switch` (`I3`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VendorUnitsIndex {
    pub schema: u32,
    pub vendor_unit_names: BTreeSet<String>,
    pub allowed_vendor_edges: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vendor_aliases: BTreeMap<String, String>,
    pub generator_allowlist: GeneratorAllowlist,
}

/// If `name` is a systemd template instance (`foo@bar.service`), returns its
/// template unit name (`foo@.service`).
pub fn systemd_template_name(name: &str) -> Option<String> {
    let (prefix, rest) = name.split_once('@')?;
    let (instance, suffix) = rest.rsplit_once('.')?;
    if prefix.is_empty() || instance.is_empty() || suffix.is_empty() {
        return None;
    }
    Some(format!("{prefix}@.{suffix}"))
}

impl VendorUnitsIndex {
    /// Returns true if `name` matches a reviewed vendor unit/alias directly OR
    /// instantiates a reviewed vendor template (e.g. `getty@tty1.service` ->
    /// `getty@.service`).
    pub fn matches_vendor_unit(&self, name: &str) -> bool {
        self.vendor_unit_names.contains(name)
            || systemd_template_name(name)
                .is_some_and(|tmpl| self.vendor_unit_names.contains(&tmpl))
    }

    /// Returns true if `name` (or its template) is explicitly allowlisted in
    /// `[allowed_vendor_edges]`.
    pub fn allows_vendor_edge(&self, name: &str) -> bool {
        self.allowed_vendor_edges.contains(name)
            || systemd_template_name(name)
                .is_some_and(|tmpl| self.allowed_vendor_edges.contains(&tmpl))
    }

    /// Resolves any reviewed vendor alias (e.g. `dbus.service` ->
    /// `dbus-broker.service`) to its canonical vendor unit ID (`R2-4`).
    pub fn canonicalize_vendor_unit<'a>(&'a self, name: &'a str) -> &'a str {
        let mut cur = name;
        for _ in 0..8 {
            match self.vendor_aliases.get(cur) {
                Some(next) if next.as_str() != cur => cur = next.as_str(),
                _ => break,
            }
        }
        cur
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == VENDOR_UNITS_INDEX_SCHEMA,
            "unsupported vendor-units index schema {}",
            self.schema
        );
        ensure!(
            !self.vendor_unit_names.is_empty(),
            "vendor-units index vendor_unit_names must not be empty"
        );
        for name in &self.vendor_unit_names {
            ensure!(
                !is_reserved_recovery_name(name),
                "vendor unit '{name}' collides with reserved loam recovery prefix"
            );
        }
        for (alias, target) in &self.vendor_aliases {
            ensure!(
                !is_reserved_recovery_name(alias) && !is_reserved_recovery_name(target),
                "vendor alias '{alias}' -> '{target}' collides with reserved loam recovery prefix"
            );
            ensure!(
                self.vendor_unit_names.contains(alias) && self.vendor_unit_names.contains(target),
                "vendor alias '{alias}' -> '{target}' references unit absent from vendor_unit_names"
            );
            ensure!(
                alias != target && !self.vendor_aliases.contains_key(target),
                "vendor alias '{alias}' -> '{target}' must map directly to a canonical vendor unit"
            );
        }
        for edge in &self.allowed_vendor_edges {
            ensure!(
                !is_reserved_recovery_name(edge),
                "allowed_vendor_edges entry '{edge}' collides with reserved loam recovery prefix"
            );
            ensure!(
                self.matches_vendor_unit(edge),
                "allowed_vendor_edges entry '{edge}' is not present in vendor_unit_names"
            );
        }
        Ok(())
    }
}

/// Reviewed baseline of Arch `/usr/lib/systemd/system` regular unit/conf files
/// (relpath -> SHA-256), symlinks (`.wants/`, `.requires/`, aliases, masks),
/// allowed candidate-to-vendor edges, and reviewed vendor generator outputs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VendorUnitsBaseline {
    pub format: u32,
    pub snapshot_date: String,
    #[serde(default)]
    pub allowed_vendor_edges: BTreeSet<String>,
    #[serde(default)]
    pub generator_allowlist: GeneratorAllowlist,
    #[serde(default)]
    pub system_generators: BTreeMap<String, String>,
    #[serde(default)]
    pub system_conf_d: BTreeMap<String, String>,
    #[serde(default)]
    pub system_preset: BTreeMap<String, String>,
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
    fn validate_fields(&self) -> Result<()> {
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
                !is_reserved_recovery_name(rel.split('/').next().unwrap_or(rel)),
                "vendor unit file '{rel}' collides with reserved recovery prefix"
            );
            ensure!(
                sha.len() == 64
                    && sha
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid sha256 '{sha}' for vendor unit '{rel}'"
            );
        }
        for rel in self.symlinks.keys() {
            ensure!(
                !rel.is_empty() && !rel.starts_with('/') && !rel.contains(".."),
                "unsafe symlink path '{rel}' in vendor-units baseline"
            );
            ensure!(
                !is_reserved_recovery_name(rel.split('/').next().unwrap_or(rel)),
                "vendor symlink '{rel}' collides with reserved recovery prefix"
            );
        }
        validate_flat_sha_map(&self.system_generators, "system_generators")?;
        validate_flat_sha_map(&self.system_conf_d, "system_conf_d")?;
        validate_flat_sha_map(&self.system_preset, "system_preset")?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        let _ = self.to_index()?;
        Ok(())
    }

    /// Validates this baseline (`S9`) and derives the runtime
    /// [`VendorUnitsIndex`] (including reviewed top-level vendor unit aliases,
    /// `R2-4`) written to `/usr/share/loam/vendor-units-names.json` inside `base`.
    pub fn to_index(&self) -> Result<VendorUnitsIndex> {
        self.validate_fields()?;
        let mut vendor_unit_names = BTreeSet::new();
        for rel in self.files.keys().chain(self.symlinks.keys()) {
            if !rel.contains('/') {
                vendor_unit_names.insert(rel.clone());
            }
        }
        let mut raw_aliases: BTreeMap<String, String> = BTreeMap::new();
        for (rel, target) in &self.symlinks {
            if rel.contains('/') || target == "/dev/null" {
                continue;
            }
            // R2-4: Normalize both relative (`./foo.service`, `foo.service`) and
            // absolute in-directory vendor targets (`/usr/lib/systemd/system/foo.service`,
            // `/lib/systemd/system/foo.service`).
            let norm = target
                .strip_prefix("/usr/lib/systemd/system/")
                .or_else(|| target.strip_prefix("/lib/systemd/system/"))
                .or_else(|| target.strip_prefix("./"))
                .unwrap_or(target.as_str());
            if !norm.contains('/') && norm != rel && vendor_unit_names.contains(norm) {
                raw_aliases.insert(rel.clone(), norm.to_string());
            }
        }
        let mut vendor_aliases = BTreeMap::new();
        for alias in raw_aliases.keys() {
            let mut cur = alias.as_str();
            let mut seen = BTreeSet::new();
            while let Some(next) = raw_aliases.get(cur) {
                ensure!(
                    seen.insert(cur),
                    "vendor alias cycle detected involving '{alias}'"
                );
                cur = next.as_str();
            }
            vendor_aliases.insert(alias.clone(), cur.to_string());
        }
        let idx = VendorUnitsIndex {
            schema: VENDOR_UNITS_INDEX_SCHEMA,
            vendor_unit_names,
            allowed_vendor_edges: self.allowed_vendor_edges.clone(),
            vendor_aliases,
            generator_allowlist: self.generator_allowlist.clone(),
        };
        idx.validate()?;
        Ok(idx)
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

    /// Audits `/usr/lib/systemd/system-generators` against `self.system_generators` (`I3`, `S22`).
    pub fn verify_generators_dir(&self, generators_dir: &Path) -> Result<usize> {
        self.validate()?;
        verify_flat_vendor_dir(generators_dir, &self.system_generators, "system-generators")
    }

    /// Audits `/usr/lib/systemd/system.conf.d` against `self.system_conf_d` (`I3`, `S22`).
    pub fn verify_system_conf_d_dir(&self, conf_dir: &Path) -> Result<usize> {
        self.validate()?;
        verify_flat_vendor_dir(conf_dir, &self.system_conf_d, "system.conf.d")
    }

    /// Audits `/usr/lib/systemd/system-preset` against `self.system_preset` (`I3`, `S7`).
    pub fn verify_system_preset_dir(&self, preset_dir: &Path) -> Result<usize> {
        self.validate()?;
        verify_flat_vendor_dir(preset_dir, &self.system_preset, "system-preset")
    }
}

fn validate_flat_sha_map(map: &BTreeMap<String, String>, label: &str) -> Result<()> {
    for (rel, sha) in map {
        ensure!(
            !rel.is_empty() && !rel.starts_with('/') && !rel.contains("..") && !rel.contains('/'),
            "unsafe entry '{rel}' in vendor-units baseline {label}"
        );
        ensure!(
            !is_reserved_recovery_name(rel) && rel != "loam-generator",
            "vendor {label} entry '{rel}' collides with reserved loam name"
        );
        ensure!(
            sha.len() == 64
                && sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid sha256 '{sha}' for vendor {label} entry '{rel}'"
        );
    }
    Ok(())
}

fn verify_flat_vendor_dir(
    dir: &Path,
    expected: &BTreeMap<String, String>,
    label: &str,
) -> Result<usize> {
    let mut actual = BTreeMap::new();
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("lstat vendor {label} {}", dir.display())),
        Ok(meta) => {
            ensure!(
                meta.file_type().is_dir() && !meta.file_type().is_symlink(),
                "vendor {label} path '{}' must be a real directory",
                dir.display()
            );
            for entry in fs::read_dir(dir)
                .with_context(|| format!("reading vendor {label} {}", dir.display()))?
            {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let path = entry.path();
                let m = fs::symlink_metadata(&path)
                    .with_context(|| format!("lstat vendor {label}/{name}"))?;
                ensure!(
                    m.file_type().is_file() && !m.file_type().is_symlink(),
                    "unexpected non-regular entry '{name}' in vendor {label}"
                );
                let bytes =
                    fs::read(&path).with_context(|| format!("reading vendor {label}/{name}"))?;
                actual.insert(name, sha256_hex(&bytes));
            }
        }
    }
    let mut violations = Vec::new();
    for (name, sha) in &actual {
        match expected.get(name) {
            None => violations.push(format!(
                "unreviewed vendor {label} file: {name} (sha256={sha})"
            )),
            Some(exp) if exp != sha => violations.push(format!(
                "mutated vendor {label} file: {name} (expected {exp}, got {sha})"
            )),
            Some(_) => {}
        }
    }
    for name in expected.keys() {
        if !actual.contains_key(name) {
            violations.push(format!("missing baseline vendor {label} file: {name}"));
        }
    }
    ensure!(
        violations.is_empty(),
        "vendor {label} audit failed ({} violation(s)): {}",
        violations.len(),
        violations.join("; ")
    );
    Ok(actual.len())
}

pub fn diff_vendor_units(
    expected: &VendorUnitsBaseline,
    actual_files: &BTreeMap<String, String>,
    actual_symlinks: &BTreeMap<String, String>,
) -> Result<VendorUnitsSummary> {
    let mut violations = Vec::new();

    for (path, actual_sha) in actual_files {
        match expected.files.get(path) {
            None => violations.push(format!(
                "unreviewed vendor unit file: {path} (sha256={actual_sha})"
            )),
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
            .take(50)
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
            allowed_vendor_edges: BTreeSet::from(["multi-user.target".into()]),
            generator_allowlist: GeneratorAllowlist::default(),
            system_generators: BTreeMap::new(),
            system_conf_d: BTreeMap::new(),
            system_preset: BTreeMap::new(),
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

        // S9: `to_index()` MUST run full baseline validation (rejecting bad format,
        // bad sha256, and traversal paths) AND extract top-level reviewed vendor aliases (R2-4).
        let mut with_alias = base.clone();
        with_alias
            .files
            .insert("dbus-broker.service".into(), "d".repeat(64));
        with_alias
            .symlinks
            .insert("dbus.service".into(), "dbus-broker.service".into());
        let idx = with_alias.to_index().expect("valid baseline with alias");
        assert_eq!(
            idx.canonicalize_vendor_unit("dbus.service"),
            "dbus-broker.service"
        );
        assert_eq!(
            idx.canonicalize_vendor_unit("multi-user.target"),
            "multi-user.target"
        );

        let mut with_abs_alias = with_alias.clone();
        with_abs_alias.symlinks.insert(
            "dbus.service".into(),
            "/usr/lib/systemd/system/dbus-broker.service".into(),
        );
        let idx_abs = with_abs_alias
            .to_index()
            .expect("valid baseline with absolute vendor alias");
        assert_eq!(
            idx_abs.canonicalize_vendor_unit("dbus.service"),
            "dbus-broker.service"
        );

        let mut bad_fmt = with_alias.clone();
        bad_fmt.format = 99;
        assert!(bad_fmt.to_index().is_err());

        let mut bad_sha = with_alias.clone();
        bad_sha
            .files
            .insert("multi-user.target".into(), "not-hex".into());
        assert!(bad_sha.to_index().is_err());

        let mut bad_rel = with_alias;
        bad_rel
            .files
            .insert("../escape.service".into(), "a".repeat(64));
        assert!(bad_rel.to_index().is_err());

        // Forbidden post-finalization residuals rejected.
        assert!(check_forbidden_residual_paths(&["etc/os-release", "etc/ld.so.cache"]).is_ok());
        assert!(check_forbidden_residual_paths(&["etc/machine-id"]).is_err());
        assert!(check_forbidden_residual_paths(&["etc/pacman.d/gnupg/pubring.gpg"]).is_err());
        assert!(check_forbidden_residual_paths(&["etc/ssh/ssh_host_ed25519_key"]).is_err());
        assert!(check_forbidden_residual_paths(&["etc/systemd/system/evil.service"]).is_err());
    }

    #[test]
    fn vendor_generators_and_system_conf_d_audit_enforces_exact_digests_and_rejects_unreviewed() {
        let base_tmp = if Path::new("/data/scratch/loam-m1").is_dir() {
            std::path::PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            std::env::temp_dir()
        };
        let work = base_tmp.join(format!("vendor-gen-audit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        let gen_dir = work.join("system-generators");
        let conf_dir = work.join("system.conf.d");
        fs::create_dir_all(&gen_dir).unwrap();

        let body = b"#!/bin/sh\nexit 0\n";
        fs::write(gen_dir.join("systemd-getty-generator"), body).unwrap();

        let mut baseline = sample_baseline();
        baseline
            .system_generators
            .insert("systemd-getty-generator".into(), sha256_hex(body));

        assert_eq!(baseline.verify_generators_dir(&gen_dir).unwrap(), 1);
        assert_eq!(baseline.verify_system_conf_d_dir(&conf_dir).unwrap(), 0);

        // Unreviewed vendor generator (e.g., zfs-mount-generator) fails closed.
        fs::write(gen_dir.join("zfs-mount-generator"), b"surprise").unwrap();
        let err = baseline.verify_generators_dir(&gen_dir).unwrap_err();
        assert!(err.to_string().contains("zfs-mount-generator"));
        fs::remove_file(gen_dir.join("zfs-mount-generator")).unwrap();

        // Unreviewed system.conf.d drop-in fails closed.
        fs::create_dir_all(&conf_dir).unwrap();
        fs::write(conf_dir.join("99-override.conf"), b"[Manager]\n").unwrap();
        assert!(baseline.verify_system_conf_d_dir(&conf_dir).is_err());

        // Unreviewed system-preset file fails closed (S7).
        let preset_dir = work.join("system-preset");
        assert_eq!(baseline.verify_system_preset_dir(&preset_dir).unwrap(), 0);
        fs::create_dir_all(&preset_dir).unwrap();
        fs::write(
            preset_dir.join("90-systemd.preset"),
            b"enable foo.service\n",
        )
        .unwrap();
        assert!(baseline.verify_system_preset_dir(&preset_dir).is_err());

        // Baseline must reject reserved `loam-generator` in system_generators.
        let mut bad_base = baseline.clone();
        bad_base
            .system_generators
            .insert("loam-generator".into(), "a".repeat(64));
        assert!(bad_base.validate().is_err());

        let _ = fs::remove_dir_all(&work);
    }
}
