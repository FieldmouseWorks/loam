use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pgp::ArchKeyring;
use crate::scratch::{
    ConfinedTempFile, confine_scratch_file, confine_scratch_path, ensure_confined_dir,
    open_readonly_scratch_file, reject_symlinks_recursive,
};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SpikeLock {
    pub format: u32,
    pub target: String,
    pub arch_archive: ArchArchive,
    #[serde(rename = "repo")]
    pub repos: Vec<LockedRepo>,
    #[serde(rename = "package")]
    pub packages: Vec<LockedPackage>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchArchive {
    pub snapshot_date: String,
    pub base_url: String,
    pub keyring_package: String,
    pub trusted_master_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LockedRepo {
    pub name: String,
    pub arch: String,
    pub db_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LockedPackage {
    pub repo: String,
    pub name: String,
    pub arch: String,
    pub version: String,
    pub filename: String,
    pub sha256: String,
    pub pgpsig_sha256: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedCache {
    pub repo_dbs: BTreeMap<String, PathBuf>,
    pub packages: BTreeMap<String, PathBuf>,
    pub signatures: BTreeMap<String, PathBuf>,
    pub pgp_signers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FetchReport {
    pub ok: bool,
    pub lock_sha256: String,
    pub cache_dir: String,
    pub downloaded: usize,
    pub verified: usize,
    pub pgp_verified: usize,
    pub cargo_home: String,
}

impl SpikeLock {
    pub fn from_file(path: &Path) -> Result<(Self, String)> {
        let raw =
            fs::read(path).with_context(|| format!("reading lock file {}", path.display()))?;
        let lock_sha256 = sha256_bytes(&raw);
        let text = String::from_utf8(raw)
            .with_context(|| format!("lock file {} is not valid UTF-8", path.display()))?;
        let lock: Self = toml::from_str(&text)
            .with_context(|| format!("parsing lock file {}", path.display()))?;
        lock.validate()?;
        Ok((lock, lock_sha256))
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == 1,
            "unsupported lock format {} (expected 1)",
            self.format
        );
        ensure!(
            self.target == "x86_64-linux-gnu",
            "unsupported lock target '{}' (expected x86_64-linux-gnu)",
            self.target
        );
        ensure!(
            self.arch_archive.base_url.starts_with("https://"),
            "arch_archive.base_url must use https://"
        );
        validate_path_segment(&self.arch_archive.snapshot_date, "snapshot_date")?;
        crate::pgp::parse_snapshot_end_of_day(&self.arch_archive.snapshot_date)?;
        validate_path_segment(&self.arch_archive.keyring_package, "keyring_package")?;
        ensure!(
            self.arch_archive.trusted_master_keys.len() >= 3,
            "arch_archive.trusted_master_keys must pin at least 3 Arch master key fingerprints"
        );
        let mut master_set = BTreeSet::new();
        for fpr in &self.arch_archive.trusted_master_keys {
            validate_pgp_fingerprint(fpr)?;
            ensure!(
                master_set.insert(fpr.to_ascii_uppercase()),
                "duplicate master key fingerprint '{fpr}'"
            );
        }

        let mut repo_names = BTreeSet::new();
        for repo in &self.repos {
            validate_path_segment(&repo.name, "repo.name")?;
            validate_path_segment(&repo.arch, "repo.arch")?;
            validate_sha256(&repo.db_sha256, &format!("repo.{}.db_sha256", repo.name))?;
            ensure!(
                repo_names.insert(repo.name.as_str()),
                "duplicate repo '{}'",
                repo.name
            );
        }

        let mut pkg_names = BTreeSet::new();
        let mut filenames = BTreeSet::new();
        for pkg in &self.packages {
            ensure!(
                repo_names.contains(pkg.repo.as_str()),
                "package '{}' references unknown repo '{}'",
                pkg.name,
                pkg.repo
            );
            validate_path_segment(&pkg.name, "package.name")?;
            validate_path_segment(&pkg.arch, "package.arch")?;
            validate_path_segment(&pkg.filename, "package.filename")?;
            validate_sha256(&pkg.sha256, &format!("package.{}.sha256", pkg.name))?;
            validate_sha256(
                &pkg.pgpsig_sha256,
                &format!("package.{}.pgpsig_sha256", pkg.name),
            )?;
            ensure!(
                pkg_names.insert(pkg.name.as_str()),
                "duplicate package '{}'",
                pkg.name
            );
            ensure!(
                filenames.insert(pkg.filename.as_str()),
                "duplicate filename '{}'",
                pkg.filename
            );
        }
        ensure!(
            pkg_names.contains(self.arch_archive.keyring_package.as_str()),
            "keyring_package '{}' not listed in [[package]]",
            self.arch_archive.keyring_package
        );
        Ok(())
    }

    pub fn fetch_to_cache(&self, cache_dir: &Path, lock_sha256: String) -> Result<FetchReport> {
        let cache_dir = ensure_confined_dir(cache_dir)?;
        let mut downloaded = 0usize;
        let mut verified = 0usize;
        let base_url = self.arch_archive.base_url.trim_end_matches('/');

        for repo in &self.repos {
            let dir = ensure_confined_dir(&self.repo_cache_dir(&cache_dir, &repo.name))?;
            let db_name = format!("{}.db", repo.name);
            let db_path = dir.join(&db_name);
            let url = format!("{base_url}/{}/os/{}/{}", repo.name, repo.arch, db_name);
            if ensure_cached_file(&db_path, &url, &repo.db_sha256)? {
                downloaded += 1;
            }
            verified += 1;
        }

        for pkg in &self.packages {
            let dir = ensure_confined_dir(&self.repo_cache_dir(&cache_dir, &pkg.repo))?;
            let repo_arch = self
                .repos
                .iter()
                .find(|r| r.name == pkg.repo)
                .map(|r| r.arch.as_str())
                .context("repo disappeared after validation")?;

            let pkg_path = dir.join(&pkg.filename);
            let pkg_url = format!("{base_url}/{}/os/{}/{}", pkg.repo, repo_arch, pkg.filename);
            if ensure_cached_file(&pkg_path, &pkg_url, &pkg.sha256)? {
                downloaded += 1;
            }
            verified += 1;

            let sig_name = format!("{}.sig", pkg.filename);
            let sig_path = dir.join(&sig_name);
            let sig_url = format!("{pkg_url}.sig");
            if ensure_cached_file(&sig_path, &sig_url, &pkg.pgpsig_sha256)? {
                downloaded += 1;
            }
            verified += 1;
        }

        let verified_cache = self.verify_cache(&cache_dir)?;
        let cargo_home = fetch_workspace_cargo_deps(&cache_dir)?;

        Ok(FetchReport {
            ok: true,
            lock_sha256,
            cache_dir: cache_dir.display().to_string(),
            downloaded,
            verified,
            pgp_verified: verified_cache.pgp_signers.len(),
            cargo_home: cargo_home.display().to_string(),
        })
    }

    pub fn verify_cache(&self, cache_dir: &Path) -> Result<VerifiedCache> {
        let cache_dir = confine_scratch_path(cache_dir)?;
        let mut repo_dbs = BTreeMap::new();
        let mut packages = BTreeMap::new();
        let mut signatures = BTreeMap::new();

        for repo in &self.repos {
            let dir = confine_scratch_path(&self.repo_cache_dir(&cache_dir, &repo.name))?;
            let db_path = dir.join(format!("{}.db", repo.name));
            verify_file_sha256(&db_path, &repo.db_sha256)?;
            repo_dbs.insert(repo.name.clone(), db_path);
        }

        for pkg in &self.packages {
            let dir = confine_scratch_path(&self.repo_cache_dir(&cache_dir, &pkg.repo))?;
            let pkg_path = dir.join(&pkg.filename);
            verify_file_sha256(&pkg_path, &pkg.sha256)?;
            let sig_path = dir.join(format!("{}.sig", pkg.filename));
            verify_file_sha256(&sig_path, &pkg.pgpsig_sha256)?;
            packages.insert(pkg.name.clone(), pkg_path);
            signatures.insert(pkg.name.clone(), sig_path);
        }

        let keyring_path = packages
            .get(&self.arch_archive.keyring_package)
            .context("locked keyring package missing")?;
        let keyring = ArchKeyring::from_keyring_pkg(
            keyring_path,
            &self.arch_archive.trusted_master_keys,
            &self.arch_archive.snapshot_date,
        )?;

        let mut pgp_signers = BTreeMap::new();
        for pkg in &self.packages {
            let pkg_path = packages.get(&pkg.name).context("verified pkg missing")?;
            let sig_path = signatures.get(&pkg.name).context("verified sig missing")?;
            let signer = keyring.verify_detached_file(pkg_path, sig_path)?;
            pgp_signers.insert(pkg.name.clone(), signer.to_hex());
        }

        Ok(VerifiedCache {
            repo_dbs,
            packages,
            signatures,
            pgp_signers,
        })
    }

    fn repo_cache_dir(&self, cache_dir: &Path, repo: &str) -> PathBuf {
        cache_dir
            .join("arch")
            .join(&self.arch_archive.snapshot_date)
            .join(repo)
    }
}

pub(crate) fn fetch_workspace_cargo_deps(cache_dir: &Path) -> Result<PathBuf> {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .context("locating workspace root")?;
    let cargo_home = ensure_confined_dir(&cache_dir.join("cargo-home"))?;
    reject_symlinks_recursive(&cargo_home)?;
    let tmpdir = ensure_confined_dir(&cache_dir.join("tmp"))?;
    reject_symlinks_recursive(&tmpdir)?;

    let status = Command::new("cargo")
        .current_dir(workspace_root)
        .env("CARGO_HOME", &cargo_home)
        .env("TMPDIR", &tmpdir)
        .args(["fetch", "--locked"])
        .status()
        .context("spawning `cargo fetch --locked` into scratch cargo-home")?;
    ensure!(
        status.success(),
        "cargo fetch --locked failed ({status}) for scratch cargo-home {}",
        cargo_home.display()
    );
    Ok(cargo_home)
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_reader<R: Read>(mut reader: R) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let file = open_readonly_scratch_file(path)?;
    sha256_reader(file).with_context(|| format!("reading {}", path.display()))
}

pub fn verify_reader_sha256<R: Read>(reader: R, label: &str, expected: &str) -> Result<()> {
    let actual = sha256_reader(reader).with_context(|| format!("reading {label}"))?;
    ensure!(
        actual == expected,
        "sha256 mismatch for {label}: expected {expected}, got {actual}"
    );
    Ok(())
}

pub fn verify_file_sha256(path: &Path, expected: &str) -> Result<()> {
    let norm = confine_scratch_file(path)?;
    if !norm.is_file() {
        bail!(
            "cached artifact missing: {} (run `loam fetch-lock` first)",
            norm.display()
        );
    }
    let file = open_readonly_scratch_file(&norm)?;
    verify_reader_sha256(file, &norm.display().to_string(), expected)
}

pub(crate) fn ensure_cached_file(path: &Path, url: &str, expected_sha256: &str) -> Result<bool> {
    let path = confine_scratch_file(path)?;
    if path.is_file() {
        let actual = sha256_file(&path)?;
        if actual == expected_sha256 {
            return Ok(false);
        }
        bail!(
            "existing cached file {} failed sha256 check: expected {}, got {}",
            path.display(),
            expected_sha256,
            actual
        );
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let parent = path.parent().context("cache target missing parent")?;
    let target_name = path.file_name().context("cache target missing filename")?;
    let tmp_name = format!(
        ".{}.part.{}.{nanos}",
        target_name.to_string_lossy(),
        std::process::id()
    );
    let (pinned_tmp, tmp_file) = ConfinedTempFile::create(parent, tmp_name)?;

    let status = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.2",
            url,
        ])
        .stdout(Stdio::from(tmp_file))
        .status()
        .with_context(|| format!("spawning curl for {url}"))?;

    if !status.success() {
        pinned_tmp.cleanup();
        bail!("curl failed ({status}) downloading {url}");
    }

    let reader = match pinned_tmp.open_readonly() {
        Ok(f) => f,
        Err(err) => {
            pinned_tmp.cleanup();
            return Err(err);
        }
    };
    let actual = match sha256_reader(reader) {
        Ok(h) => h,
        Err(err) => {
            pinned_tmp.cleanup();
            return Err(err).context("hashing downloaded temp file");
        }
    };
    if actual != expected_sha256 {
        pinned_tmp.cleanup();
        bail!(
            "downloaded {} sha256 mismatch: expected {}, got {}",
            url,
            expected_sha256,
            actual
        );
    }

    pinned_tmp
        .commit_as(target_name)
        .with_context(|| format!("committing downloaded artifact {}", path.display()))?;
    Ok(true)
}

pub(crate) fn validate_sha256(value: &str, field: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid sha256 in {field}: expected 64 lowercase hex characters"
    );
    Ok(())
}

pub(crate) fn validate_pgp_fingerprint(value: &str) -> Result<()> {
    ensure!(
        value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid OpenPGP v4 fingerprint '{value}': expected 40 hex characters"
    );
    Ok(())
}

pub(crate) fn validate_path_segment(value: &str, field: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && !value.contains('/')
            && !value.contains('\\')
            && !value.contains('\0')
            && value != "."
            && value != "..",
        "unsafe path segment in {field}: '{value}'"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::path::Path;

    #[test]
    fn spike0_fixture_lock_validates_and_rejects_traversal_and_bad_hash() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/spike0.lock");
        let (lock, digest) = SpikeLock::from_file(&path).expect("spike0.lock must parse");
        assert_eq!(digest.len(), 64);
        assert_eq!(lock.arch_archive.snapshot_date, "2026-12-28");
        assert_eq!(lock.packages.len(), 6);

        let mut traversal = lock.clone();
        traversal.packages[0].filename = "../escape.pkg.tar.zst".into();
        let err = traversal.validate().unwrap_err().to_string();
        assert!(err.contains("unsafe path segment"), "unexpected err: {err}");

        let mut bad_hash = lock.clone();
        bad_hash.packages[0].sha256 = "not-a-valid-sha256".into();
        let err = bad_hash.validate().unwrap_err().to_string();
        assert!(err.contains("invalid sha256"), "unexpected err: {err}");

        let mut dup_case_master = lock;
        let first = dup_case_master.arch_archive.trusted_master_keys[0].clone();
        dup_case_master.arch_archive.trusted_master_keys[1] = first.to_ascii_lowercase();
        let err = dup_case_master.validate().unwrap_err().to_string();
        assert!(
            err.contains("duplicate master key"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn verify_reader_rejects_tampered_bytes_in_memory() {
        let expected = sha256_bytes(b"good-db");
        verify_reader_sha256(Cursor::new(b"good-db"), "core.db", &expected).unwrap();
        let err = verify_reader_sha256(Cursor::new(b"corrupt-db"), "core.db", &expected)
            .unwrap_err()
            .to_string();
        assert!(err.contains("sha256 mismatch"), "unexpected err: {err}");
    }
}
