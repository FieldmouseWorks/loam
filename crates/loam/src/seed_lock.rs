use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::lock::{
    ArchArchive, FetchReport, LockedPackage, LockedRepo, VerifiedCache, ensure_cached_file,
    fetch_workspace_cargo_deps, sha256_bytes, validate_path_segment, validate_pgp_fingerprint,
    validate_sha256, verify_file_sha256,
};
use crate::pgp::{
    ArchKeyring, parse_snapshot_end_of_day, verify_detached_against_cert_armored,
    verify_detached_against_pinned_primary_cert,
};
use crate::scratch::{confine_scratch_path, ensure_confined_dir, read_confined_fixture_file};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalKeyring {
    pub filename: String,
    pub url: String,
    pub sha256: String,
    pub pgpsig_sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LockedAppSpec {
    pub cargo_lock_sha256: String,
    pub rustc_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ZfsSourceLock {
    pub version: String,
    pub tarball_url: String,
    pub tarball_filename: String,
    pub tarball_sha256: String,
    pub sig_url: String,
    pub sig_filename: String,
    pub sig_sha256: String,
    pub signing_key_file: String,
    pub signing_key_fpr: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SeedLock {
    pub format: u32,
    pub target: String,
    pub builder: BuilderLock,
    pub arch_archive: ArchArchive,
    #[serde(default, rename = "historical_keyring")]
    pub historical_keyrings: Vec<HistoricalKeyring>,
    #[serde(rename = "repo")]
    pub repos: Vec<LockedRepo>,
    pub zfs: ZfsSourceLock,
    #[serde(rename = "package")]
    pub packages: Vec<LockedPackage>,
    #[serde(default, rename = "zfs_build_package")]
    pub zfs_build_packages: Vec<LockedPackage>,
    pub rustup_offline_fixture: RustupOfflineLock,
    pub apps: BTreeMap<String, LockedAppSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuilderLock {
    pub appliance_image_url: String,
    pub appliance_image_filename: String,
    pub appliance_image_sha256: String,
    pub appliance_image_sig_sha256: String,
    pub appliance_signing_key_fpr: String,
    pub appliance_signing_key_file: String,
    pub composefs_rs_version: String,
    pub compiler_version: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RustupOfflineLock {
    pub dist_base_url: String,
    pub rustup_init_url: String,
    pub rustup_init_sha256: String,
    pub dist_date: String,
    pub toolchain: String,
    pub channel_toml_sha256: String,
    pub channel_toml_sidecar_sha256: String,
    #[serde(rename = "component")]
    pub components: Vec<LockedRustComponent>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LockedRustComponent {
    pub name: String,
    pub filename: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedSeedCache {
    pub arch: VerifiedCache,
    pub zfs_build_packages: BTreeMap<String, PathBuf>,
    pub zfs_build_signatures: BTreeMap<String, PathBuf>,
    pub zfs_tarball: PathBuf,
    pub zfs_sig: PathBuf,
    pub builder_image: PathBuf,
    pub builder_sig: PathBuf,
    pub rustup_dir: PathBuf,
    pub cargo_home: PathBuf,
}

impl SeedLock {
    pub fn from_file(path: &Path) -> Result<(Self, String, PathBuf)> {
        let raw =
            fs::read(path).with_context(|| format!("reading seed lock {}", path.display()))?;
        let lock_sha256 = sha256_bytes(&raw);
        let text = String::from_utf8(raw)
            .with_context(|| format!("seed lock {} is not valid UTF-8", path.display()))?;
        let lock: Self = toml::from_str(&text)
            .with_context(|| format!("parsing seed lock {}", path.display()))?;
        let lock_dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        lock.validate()?;
        Ok((lock, lock_sha256, lock_dir))
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == 1,
            "unsupported seed lock format {} (expected 1)",
            self.format
        );
        ensure!(
            self.target == "x86_64-linux-gnu",
            "unsupported seed lock target '{}'",
            self.target
        );
        ensure!(
            self.builder.appliance_image_url.starts_with("https://"),
            "builder.appliance_image_url must use https://"
        );
        validate_path_segment(
            &self.builder.appliance_image_filename,
            "builder.appliance_image_filename",
        )?;
        validate_sha256(
            &self.builder.appliance_image_sha256,
            "builder.appliance_image_sha256",
        )?;
        validate_sha256(
            &self.builder.appliance_image_sig_sha256,
            "builder.appliance_image_sig_sha256",
        )?;
        validate_pgp_fingerprint(&self.builder.appliance_signing_key_fpr)?;
        validate_path_segment(
            &self.builder.appliance_signing_key_file,
            "builder.appliance_signing_key_file",
        )?;
        ensure!(
            self.builder.composefs_rs_version == "0.10.1",
            "composefs_rs_version must be pinned to 0.10.1"
        );

        self.validate_arch()?;
        self.validate_zfs()?;
        self.validate_rustup()?;
        self.validate_apps()?;
        Ok(())
    }

    fn validate_zfs(&self) -> Result<()> {
        let z = &self.zfs;
        validate_path_segment(&z.version, "zfs.version")?;
        ensure!(
            z.tarball_url.starts_with("https://") && z.sig_url.starts_with("https://"),
            "zfs tarball_url and sig_url must use https://"
        );
        validate_path_segment(&z.tarball_filename, "zfs.tarball_filename")?;
        validate_path_segment(&z.sig_filename, "zfs.sig_filename")?;
        validate_sha256(&z.tarball_sha256, "zfs.tarball_sha256")?;
        validate_sha256(&z.sig_sha256, "zfs.sig_sha256")?;
        validate_path_segment(&z.signing_key_file, "zfs.signing_key_file")?;
        validate_pgp_fingerprint(&z.signing_key_fpr)?;
        ensure!(
            !self.zfs_build_packages.is_empty(),
            "seed.lock must pin [[zfs_build_package]] entries for OpenZFS compilation"
        );
        Ok(())
    }

    fn validate_apps(&self) -> Result<()> {
        ensure!(
            !self.apps.is_empty(),
            "seed.lock must pin at least one [apps.<name>] entry (M1_SPEC §4.2)"
        );
        for (name, spec) in &self.apps {
            validate_path_segment(name, "apps.<name>")?;
            validate_sha256(
                &spec.cargo_lock_sha256,
                &format!("apps.{name}.cargo_lock_sha256"),
            )?;
            validate_path_segment(&spec.rustc_version, &format!("apps.{name}.rustc_version"))?;
            ensure!(
                spec.rustc_version == self.rustup_offline_fixture.toolchain,
                "apps.{name}.rustc_version '{}' != locked rustup toolchain '{}'",
                spec.rustc_version,
                self.rustup_offline_fixture.toolchain
            );
        }
        Ok(())
    }

    /// Validates that every app declared in the host manifest is pinned in
    /// `[apps.<name>]` and that the staged workspace `Cargo.lock` matches the
    /// pinned `cargo_lock_sha256` (S5).
    pub fn validate_workspace_apps(
        &self,
        declared_apps: &BTreeMap<String, crate::schema::AppSpec>,
        staged_workspace_dir: &Path,
    ) -> Result<()> {
        let cargo_lock_path = staged_workspace_dir.join("Cargo.lock");
        let meta = fs::symlink_metadata(&cargo_lock_path)
            .with_context(|| format!("lstat {}", cargo_lock_path.display()))?;
        ensure!(
            !meta.file_type().is_symlink() && meta.file_type().is_file(),
            "Cargo.lock at {} must be a regular file",
            cargo_lock_path.display()
        );
        let cargo_lock_bytes = fs::read(&cargo_lock_path)
            .with_context(|| format!("reading {}", cargo_lock_path.display()))?;
        let cargo_lock_sha = sha256_bytes(&cargo_lock_bytes);
        for app_name in declared_apps.keys() {
            let locked = self.apps.get(app_name).with_context(|| {
                format!("seed.lock missing [apps.{app_name}] pin required by manifest")
            })?;
            ensure!(
                cargo_lock_sha == locked.cargo_lock_sha256,
                "staged Cargo.lock sha256 '{cargo_lock_sha}' != seed.lock apps.{app_name}.cargo_lock_sha256 '{}'",
                locked.cargo_lock_sha256
            );
            ensure!(
                locked.rustc_version == self.rustup_offline_fixture.toolchain,
                "apps.{app_name}.rustc_version '{}' != locked rustup toolchain '{}'",
                locked.rustc_version,
                self.rustup_offline_fixture.toolchain
            );
        }
        Ok(())
    }

    fn validate_arch(&self) -> Result<()> {
        ensure!(
            self.arch_archive.base_url.starts_with("https://"),
            "arch_archive.base_url must use https://"
        );
        validate_path_segment(&self.arch_archive.snapshot_date, "snapshot_date")?;
        parse_snapshot_end_of_day(&self.arch_archive.snapshot_date)?;
        validate_path_segment(&self.arch_archive.keyring_package, "keyring_package")?;
        ensure!(
            self.arch_archive.trusted_master_keys.len() >= 3,
            "need at least 3 pinned Arch master key fingerprints"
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
        validate_locked_package_list(
            &self.packages,
            "package",
            &repo_names,
            &mut pkg_names,
            &mut filenames,
        )?;
        ensure!(
            pkg_names.contains(self.arch_archive.keyring_package.as_str()),
            "keyring_package '{}' missing from [[package]]",
            self.arch_archive.keyring_package
        );
        validate_locked_package_list(
            &self.zfs_build_packages,
            "zfs_build_package",
            &repo_names,
            &mut pkg_names,
            &mut filenames,
        )?;
        let mut hist_names = BTreeSet::new();
        for hk in &self.historical_keyrings {
            validate_path_segment(&hk.filename, "historical_keyring.filename")?;
            ensure!(
                hk.url.starts_with("https://"),
                "historical_keyring.url must use https://"
            );
            validate_sha256(
                &hk.sha256,
                &format!("historical_keyring.{}.sha256", hk.filename),
            )?;
            validate_sha256(
                &hk.pgpsig_sha256,
                &format!("historical_keyring.{}.pgpsig_sha256", hk.filename),
            )?;
            ensure!(
                hist_names.insert(hk.filename.as_str()),
                "duplicate historical_keyring '{}'",
                hk.filename
            );
        }
        Ok(())
    }

    fn validate_rustup(&self) -> Result<()> {
        let r = &self.rustup_offline_fixture;
        ensure!(
            r.dist_base_url.starts_with("https://") && r.rustup_init_url.starts_with("https://"),
            "rustup URLs must use https://"
        );
        validate_path_segment(&r.dist_date, "rustup.dist_date")?;
        parse_snapshot_end_of_day(&r.dist_date)?;
        validate_path_segment(&r.toolchain, "rustup.toolchain")?;
        validate_sha256(&r.rustup_init_sha256, "rustup.rustup_init_sha256")?;
        validate_sha256(&r.channel_toml_sha256, "rustup.channel_toml_sha256")?;
        validate_sha256(
            &r.channel_toml_sidecar_sha256,
            "rustup.channel_toml_sidecar_sha256",
        )?;
        let mut names = BTreeSet::new();
        for comp in &r.components {
            validate_path_segment(&comp.name, "rustup.component.name")?;
            validate_path_segment(&comp.filename, "rustup.component.filename")?;
            validate_sha256(&comp.sha256, &format!("rustup.{}.sha256", comp.name))?;
            ensure!(
                names.insert(comp.name.as_str()),
                "duplicate rustup component '{}'",
                comp.name
            );
        }
        for req in ["rustc", "cargo", "rust-std"] {
            ensure!(
                names.contains(req),
                "rustup_offline_fixture missing required component '{req}'"
            );
        }
        Ok(())
    }

    pub fn fetch_to_cache(
        &self,
        cache_dir: &Path,
        lock_dir: &Path,
        lock_sha256: String,
    ) -> Result<FetchReport> {
        let cache_dir = ensure_confined_dir(cache_dir)?;
        let (dl_a, ver_a) = self.fetch_builder_and_arch(&cache_dir)?;
        let (dl_z, ver_z) = self.fetch_zfs_source(&cache_dir)?;
        let (dl_r, ver_r) = self.fetch_rustup_mirror(&cache_dir)?;

        let cargo_home = fetch_workspace_cargo_deps(&cache_dir)?;
        let verified_cache = self.verify_cache(&cache_dir, lock_dir)?;

        Ok(FetchReport {
            ok: true,
            lock_sha256,
            cache_dir: cache_dir.display().to_string(),
            downloaded: dl_a + dl_z + dl_r,
            verified: ver_a + ver_z + ver_r,
            pgp_verified: verified_cache.arch.pgp_signers.len()
                + 2
                + self.historical_keyrings.len(),
            cargo_home: cargo_home.display().to_string(),
        })
    }

    fn fetch_zfs_source(&self, cache_dir: &Path) -> Result<(usize, usize)> {
        let mut downloaded = 0usize;
        let zfs_dir = ensure_confined_dir(&cache_dir.join("zfs"))?;
        if ensure_cached_file(
            &zfs_dir.join(&self.zfs.tarball_filename),
            &self.zfs.tarball_url,
            &self.zfs.tarball_sha256,
        )? {
            downloaded += 1;
        }
        if ensure_cached_file(
            &zfs_dir.join(&self.zfs.sig_filename),
            &self.zfs.sig_url,
            &self.zfs.sig_sha256,
        )? {
            downloaded += 1;
        }
        Ok((downloaded, 2))
    }

    fn fetch_builder_and_arch(&self, cache_dir: &Path) -> Result<(usize, usize)> {
        let mut downloaded = 0usize;
        let mut verified = 0usize;

        let builder_dir = ensure_confined_dir(&cache_dir.join("builder"))?;
        let img_path = builder_dir.join(&self.builder.appliance_image_filename);
        if ensure_cached_file(
            &img_path,
            &self.builder.appliance_image_url,
            &self.builder.appliance_image_sha256,
        )? {
            downloaded += 1;
        }
        verified += 1;
        let sig_path = builder_dir.join(format!("{}.sig", self.builder.appliance_image_filename));
        let sig_url = format!("{}.sig", self.builder.appliance_image_url);
        if ensure_cached_file(
            &sig_path,
            &sig_url,
            &self.builder.appliance_image_sig_sha256,
        )? {
            downloaded += 1;
        }
        verified += 1;

        let base_url = self.arch_archive.base_url.trim_end_matches('/');
        for repo in &self.repos {
            let dir = ensure_confined_dir(&self.repo_cache_dir(cache_dir, &repo.name))?;
            let db_name = format!("{}.db", repo.name);
            let url = format!("{base_url}/{}/os/{}/{}", repo.name, repo.arch, db_name);
            if ensure_cached_file(&dir.join(&db_name), &url, &repo.db_sha256)? {
                downloaded += 1;
            }
            verified += 1;
        }
        for pkg in self.packages.iter().chain(&self.zfs_build_packages) {
            let dir = ensure_confined_dir(&self.repo_cache_dir(cache_dir, &pkg.repo))?;
            let repo_arch = self
                .repos
                .iter()
                .find(|r| r.name == pkg.repo)
                .map(|r| r.arch.as_str())
                .context("repo disappeared after validation")?;
            let pkg_url = format!("{base_url}/{}/os/{}/{}", pkg.repo, repo_arch, pkg.filename);
            if ensure_cached_file(&dir.join(&pkg.filename), &pkg_url, &pkg.sha256)? {
                downloaded += 1;
            }
            verified += 1;
            let sig_name = format!("{}.sig", pkg.filename);
            if ensure_cached_file(
                &dir.join(&sig_name),
                &format!("{pkg_url}.sig"),
                &pkg.pgpsig_sha256,
            )? {
                downloaded += 1;
            }
            verified += 1;
        }
        if !self.historical_keyrings.is_empty() {
            let hist_dir = ensure_confined_dir(&cache_dir.join("arch/historical"))?;
            for hk in &self.historical_keyrings {
                if ensure_cached_file(&hist_dir.join(&hk.filename), &hk.url, &hk.sha256)? {
                    downloaded += 1;
                }
                verified += 1;
                let sig_name = format!("{}.sig", hk.filename);
                if ensure_cached_file(
                    &hist_dir.join(&sig_name),
                    &format!("{}.sig", hk.url),
                    &hk.pgpsig_sha256,
                )? {
                    downloaded += 1;
                }
                verified += 1;
            }
        }
        Ok((downloaded, verified))
    }

    fn fetch_rustup_mirror(&self, cache_dir: &Path) -> Result<(usize, usize)> {
        let mut downloaded = 0usize;
        let mut verified = 0usize;
        let r = &self.rustup_offline_fixture;
        let rustup_dir = ensure_confined_dir(&cache_dir.join("rustup"))?;
        let dist_dir = ensure_confined_dir(&rustup_dir.join("dist"))?;
        let dated_dir = ensure_confined_dir(&dist_dir.join(&r.dist_date))?;
        let dist_base = r.dist_base_url.trim_end_matches('/');

        if ensure_cached_file(
            &rustup_dir.join("rustup-init"),
            &r.rustup_init_url,
            &r.rustup_init_sha256,
        )? {
            downloaded += 1;
        }
        verified += 1;

        let chan_name = format!("channel-rust-{}.toml", r.toolchain);
        let chan_url = format!("{dist_base}/{chan_name}");
        if ensure_cached_file(
            &dist_dir.join(&chan_name),
            &chan_url,
            &r.channel_toml_sha256,
        )? {
            downloaded += 1;
        }
        verified += 1;

        let sidecar_name = format!("{chan_name}.sha256");
        let sidecar_url = format!("{chan_url}.sha256");
        if ensure_cached_file(
            &dist_dir.join(&sidecar_name),
            &sidecar_url,
            &r.channel_toml_sidecar_sha256,
        )? {
            downloaded += 1;
        }
        verified += 1;

        for comp in &r.components {
            let url = format!("{dist_base}/{}/{}", r.dist_date, comp.filename);
            if ensure_cached_file(&dated_dir.join(&comp.filename), &url, &comp.sha256)? {
                downloaded += 1;
            }
            verified += 1;
        }
        Ok((downloaded, verified))
    }

    pub fn verify_cache(&self, cache_dir: &Path, lock_dir: &Path) -> Result<VerifiedSeedCache> {
        let cache_dir = confine_scratch_path(cache_dir)?;

        let (builder_image, builder_sig) = self.verify_builder_cache(&cache_dir, lock_dir)?;
        let (zfs_tarball, zfs_sig) = self.verify_zfs_cache(&cache_dir, lock_dir)?;
        let verified_arch = self.verify_arch_cache(&cache_dir)?;
        let rustup_dir = self.verify_rustup_cache(&cache_dir)?;

        let cargo_home = confine_scratch_path(&cache_dir.join("cargo-home"))?;
        ensure!(
            cargo_home.is_dir(),
            "scratch cargo-home missing at {} (run `loam fetch-lock` first)",
            cargo_home.display()
        );

        Ok(VerifiedSeedCache {
            arch: verified_arch.arch,
            zfs_build_packages: verified_arch.zfs_build_packages,
            zfs_build_signatures: verified_arch.zfs_build_signatures,
            zfs_tarball,
            zfs_sig,
            builder_image,
            builder_sig,
            rustup_dir,
            cargo_home,
        })
    }

    fn verify_zfs_cache(&self, cache_dir: &Path, lock_dir: &Path) -> Result<(PathBuf, PathBuf)> {
        let zfs_dir = confine_scratch_path(&cache_dir.join("zfs"))?;
        let tarball = zfs_dir.join(&self.zfs.tarball_filename);
        let sig = zfs_dir.join(&self.zfs.sig_filename);
        verify_file_sha256(&tarball, &self.zfs.tarball_sha256)?;
        verify_file_sha256(&sig, &self.zfs.sig_sha256)?;

        let cert_bytes = read_confined_fixture_file(lock_dir, &self.zfs.signing_key_file)
            .context("reading confined pinned OpenZFS signing cert")?;
        let eval_time = parse_snapshot_end_of_day(&self.arch_archive.snapshot_date)?;
        verify_detached_against_pinned_primary_cert(
            &cert_bytes,
            &self.zfs.signing_key_fpr,
            &tarball,
            &sig,
            eval_time,
        )
        .context("verifying OpenZFS release tarball OpenPGP signature")?;
        Ok((tarball, sig))
    }

    fn verify_builder_cache(
        &self,
        cache_dir: &Path,
        lock_dir: &Path,
    ) -> Result<(PathBuf, PathBuf)> {
        let builder_dir = confine_scratch_path(&cache_dir.join("builder"))?;
        let builder_image = builder_dir.join(&self.builder.appliance_image_filename);
        let builder_sig =
            builder_dir.join(format!("{}.sig", self.builder.appliance_image_filename));
        verify_file_sha256(&builder_image, &self.builder.appliance_image_sha256)?;
        verify_file_sha256(&builder_sig, &self.builder.appliance_image_sig_sha256)?;

        let cert_bytes =
            read_confined_fixture_file(lock_dir, &self.builder.appliance_signing_key_file)
                .context("reading confined pinned builder cert")?;
        let eval_time = parse_snapshot_end_of_day(&self.arch_archive.snapshot_date)?;
        verify_detached_against_cert_armored(
            &cert_bytes,
            &self.builder.appliance_signing_key_fpr,
            &builder_image,
            &builder_sig,
            eval_time,
        )
        .context("verifying Arch builder QCOW2 OpenPGP signature")?;
        Ok((builder_image, builder_sig))
    }

    fn verify_arch_cache(&self, cache_dir: &Path) -> Result<VerifiedArchClosures> {
        let mut repo_dbs = BTreeMap::new();
        let mut packages = BTreeMap::new();
        let mut signatures = BTreeMap::new();
        let mut zfs_build_packages = BTreeMap::new();
        let mut zfs_build_signatures = BTreeMap::new();
        for repo in &self.repos {
            let dir = confine_scratch_path(&self.repo_cache_dir(cache_dir, &repo.name))?;
            let db_path = dir.join(format!("{}.db", repo.name));
            verify_file_sha256(&db_path, &repo.db_sha256)?;
            repo_dbs.insert(repo.name.clone(), db_path);
        }
        for pkg in &self.packages {
            let dir = confine_scratch_path(&self.repo_cache_dir(cache_dir, &pkg.repo))?;
            let pkg_path = dir.join(&pkg.filename);
            let sig_path = dir.join(format!("{}.sig", pkg.filename));
            verify_file_sha256(&pkg_path, &pkg.sha256)?;
            verify_file_sha256(&sig_path, &pkg.pgpsig_sha256)?;
            packages.insert(pkg.name.clone(), pkg_path);
            signatures.insert(pkg.name.clone(), sig_path);
        }
        for pkg in &self.zfs_build_packages {
            let dir = confine_scratch_path(&self.repo_cache_dir(cache_dir, &pkg.repo))?;
            let pkg_path = dir.join(&pkg.filename);
            let sig_path = dir.join(format!("{}.sig", pkg.filename));
            verify_file_sha256(&pkg_path, &pkg.sha256)?;
            verify_file_sha256(&sig_path, &pkg.pgpsig_sha256)?;
            zfs_build_packages.insert(pkg.name.clone(), pkg_path);
            zfs_build_signatures.insert(pkg.name.clone(), sig_path);
        }
        let keyring_path = packages
            .get(&self.arch_archive.keyring_package)
            .context("locked keyring package missing")?;
        let mut verified_hist_paths: Vec<PathBuf> = Vec::new();
        let mut keyring = ArchKeyring::from_keyring_pkg(
            keyring_path,
            &self.arch_archive.trusted_master_keys,
            &self.arch_archive.snapshot_date,
        )?;
        if !self.historical_keyrings.is_empty() {
            let hist_dir = confine_scratch_path(&cache_dir.join("arch/historical"))?;
            for hk in &self.historical_keyrings {
                let hp = hist_dir.join(&hk.filename);
                let hs = hist_dir.join(format!("{}.sig", hk.filename));
                verify_file_sha256(&hp, &hk.sha256)?;
                verify_file_sha256(&hs, &hk.pgpsig_sha256)?;
                keyring
                    .verify_detached_file(&hp, &hs)
                    .with_context(|| format!("verifying historical keyring {}", hk.filename))?;
                verified_hist_paths.push(hp);
                let refs: Vec<&Path> = verified_hist_paths.iter().map(PathBuf::as_path).collect();
                keyring = ArchKeyring::from_keyring_pkg_with_historical(
                    keyring_path,
                    &refs,
                    &self.arch_archive.trusted_master_keys,
                    &self.arch_archive.snapshot_date,
                )?;
            }
        }
        let mut pgp_signers = BTreeMap::new();
        for pkg in &self.packages {
            let pkg_path = packages.get(&pkg.name).context("pkg missing")?;
            let sig_path = signatures.get(&pkg.name).context("sig missing")?;
            let signer = keyring.verify_detached_file(pkg_path, sig_path)?;
            pgp_signers.insert(pkg.name.clone(), signer.to_hex());
        }
        for pkg in &self.zfs_build_packages {
            let pkg_path = zfs_build_packages
                .get(&pkg.name)
                .context("zfs_build pkg missing")?;
            let sig_path = zfs_build_signatures
                .get(&pkg.name)
                .context("zfs_build sig missing")?;
            let signer = keyring.verify_detached_file(pkg_path, sig_path)?;
            pgp_signers.insert(pkg.name.clone(), signer.to_hex());
        }
        Ok(VerifiedArchClosures {
            arch: VerifiedCache {
                repo_dbs,
                packages,
                signatures,
                pgp_signers,
            },
            zfs_build_packages,
            zfs_build_signatures,
        })
    }

    fn verify_rustup_cache(&self, cache_dir: &Path) -> Result<PathBuf> {
        let r = &self.rustup_offline_fixture;
        let rustup_dir = confine_scratch_path(&cache_dir.join("rustup"))?;
        let dist_dir = confine_scratch_path(&rustup_dir.join("dist"))?;
        let dated_dir = confine_scratch_path(&dist_dir.join(&r.dist_date))?;
        verify_file_sha256(&rustup_dir.join("rustup-init"), &r.rustup_init_sha256)?;
        let chan_name = format!("channel-rust-{}.toml", r.toolchain);
        verify_file_sha256(&dist_dir.join(&chan_name), &r.channel_toml_sha256)?;
        verify_file_sha256(
            &dist_dir.join(format!("{chan_name}.sha256")),
            &r.channel_toml_sidecar_sha256,
        )?;
        for comp in &r.components {
            verify_file_sha256(&dated_dir.join(&comp.filename), &comp.sha256)?;
        }
        Ok(rustup_dir)
    }

    fn repo_cache_dir(&self, cache_dir: &Path, repo: &str) -> PathBuf {
        cache_dir
            .join("arch")
            .join(&self.arch_archive.snapshot_date)
            .join(repo)
    }
}

struct VerifiedArchClosures {
    arch: VerifiedCache,
    zfs_build_packages: BTreeMap<String, PathBuf>,
    zfs_build_signatures: BTreeMap<String, PathBuf>,
}

fn validate_locked_package_list<'a>(
    packages: &'a [LockedPackage],
    label: &str,
    repo_names: &BTreeSet<&str>,
    pkg_names: &mut BTreeSet<&'a str>,
    filenames: &mut BTreeSet<&'a str>,
) -> Result<()> {
    for pkg in packages {
        ensure!(
            repo_names.contains(pkg.repo.as_str()),
            "{label} '{}' references unknown repo '{}'",
            pkg.name,
            pkg.repo
        );
        validate_path_segment(&pkg.name, &format!("{label}.name"))?;
        validate_path_segment(&pkg.arch, &format!("{label}.arch"))?;
        validate_path_segment(&pkg.filename, &format!("{label}.filename"))?;
        validate_sha256(&pkg.sha256, &format!("{label}.{}.sha256", pkg.name))?;
        validate_sha256(
            &pkg.pgpsig_sha256,
            &format!("{label}.{}.pgpsig_sha256", pkg.name),
        )?;
        ensure!(
            pkg_names.insert(pkg.name.as_str()),
            "duplicate or overlapping {label} '{}'",
            pkg.name
        );
        ensure!(
            filenames.insert(pkg.filename.as_str()),
            "duplicate filename '{}' in {label}",
            pkg.filename
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_fixture_lock_validates_and_rejects_bad_fields() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/seed.lock");
        let (lock, sha, _dir) = SeedLock::from_file(&path).expect("seed.lock must validate");
        assert_eq!(sha.len(), 64);
        assert_eq!(lock.arch_archive.snapshot_date, "2026-12-28");
        assert!(lock.packages.len() >= 100);
        assert_eq!(lock.rustup_offline_fixture.toolchain, "1.100.1");

        let mut bad_comp = lock.clone();
        bad_comp
            .rustup_offline_fixture
            .components
            .retain(|c| c.name != "rustc");
        assert!(bad_comp.validate().is_err());

        let mut bad_composefs = lock;
        bad_composefs.builder.composefs_rs_version = "0.9.0".into();
        assert!(bad_composefs.validate().is_err());
    }
}
