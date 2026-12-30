use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

/// Symbolic reference to a file inside a named app payload (never embedding an
/// `/opt/loam/apps/<digest>` literal in `config`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppRef {
    pub app: String,
    pub rel_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppEntry {
    pub rel_root: String,
    pub binary: String,
}

/// Validates a relative path confined beneath a root (no leading `/`, no `..`,
/// no `.` or empty components, no NUL or backslash).
pub fn validate_confined_rel_path(rel: &str, field: &str) -> Result<PathBuf> {
    ensure!(!rel.is_empty(), "empty relative path in {field}");
    ensure!(
        !rel.starts_with('/') && !rel.contains('\\') && !rel.contains('\0'),
        "unsafe relative path in {field}: '{rel}'"
    );
    let mut out = PathBuf::new();
    for seg in rel.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "path traversal or empty segment in {field}: '{rel}'"
        );
        out.push(seg);
    }
    Ok(out)
}

impl AppEntry {
    pub fn validate(&self, app_name: &str) -> Result<()> {
        let root =
            validate_confined_rel_path(&self.rel_root, &format!("apps.{app_name}.rel_root"))?;
        let bin = validate_confined_rel_path(&self.binary, &format!("apps.{app_name}.binary"))?;
        ensure!(
            bin.starts_with(&root) && bin != root,
            "apps.{app_name}.binary '{}' must stay inside rel_root '{}'",
            self.binary,
            self.rel_root
        );
        Ok(())
    }
}

impl AppRef {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.app.is_empty()
                && !self.app.contains('/')
                && !self.app.contains('\\')
                && !self.app.contains('\0')
                && self.app != "."
                && self.app != "..",
            "invalid app name '{}'",
            self.app
        );
        validate_confined_rel_path(&self.rel_path, "AppRef.rel_path")?;
        Ok(())
    }

    /// Resolves `AppRef` against an already-mounted verified `apps` root,
    /// ensuring the target exists and no symlink escapes the verified root.
    pub fn resolve_on_mounted_root(
        &self,
        apps_mount_root: &Path,
        entry: &AppEntry,
    ) -> Result<PathBuf> {
        self.validate()?;
        entry.validate(&self.app)?;
        let rel_root = validate_confined_rel_path(&entry.rel_root, "rel_root")?;
        let rel_target = validate_confined_rel_path(&self.rel_path, "rel_path")?;

        let canonical_root = fs::canonicalize(apps_mount_root)
            .with_context(|| format!("canonicalizing apps root {}", apps_mount_root.display()))?;
        let expected_app_root = canonical_root.join(&rel_root);
        let candidate = expected_app_root.join(&rel_target);
        let canonical_target = fs::canonicalize(&candidate)
            .with_context(|| format!("resolving AppRef target {}", candidate.display()))?;

        ensure!(
            canonical_target.starts_with(&expected_app_root),
            "AppRef({},{}) escaped verified app root '{}' to '{}'",
            self.app,
            self.rel_path,
            expected_app_root.display(),
            canonical_target.display()
        );
        for comp in rel_target.components() {
            if !matches!(comp, Component::Normal(_)) {
                bail!("unexpected component in AppRef '{}'", self.rel_path);
            }
        }
        Ok(canonical_target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_appref_traversal_and_absolute_paths() {
        let good = AppRef {
            app: "m1-probe".into(),
            rel_path: "bin/m1-probe-svc".into(),
        };
        assert!(good.validate().is_ok());

        for bad_rel in [
            "/usr/bin/sh",
            "../other/bin/x",
            "bin/../../etc/passwd",
            "./bin/x",
            "bin//x",
            "",
        ] {
            let r = AppRef {
                app: "m1-probe".into(),
                rel_path: bad_rel.into(),
            };
            assert!(r.validate().is_err(), "expected failure for '{bad_rel}'");
        }

        let bad_entry = AppEntry {
            rel_root: "m1-probe".into(),
            binary: "other-app/bin/evil".into(),
        };
        assert!(bad_entry.validate("m1-probe").is_err());
    }
}
