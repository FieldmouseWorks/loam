use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::AgentFinalizeSummary;
use loam_core::seed::{sha256_hex, sign_domain_payload, verify_domain_payload};
use loam_core::units_manifest::STATIC_TRUSTED_BASE_UNIT_TEXTS;
use loam_core::vendor_units::VendorUnitsBaseline;
use serde::{Deserialize, Serialize};

use crate::builder::EXPECTED_KERNEL_RELEASE;
use crate::ir::LinkedHost;
use crate::render::RenderedConfig;
use crate::scratch::{confine_scratch_file, open_readonly_scratch_file, write_atomic_scratch_file};
use crate::seed_lock::SeedLock;

const CACHE_INDEX_SCHEMA: u32 = 3;
/// Versioned cache-index filename (`S17`): schema-3 warm stores (with OpenZFS
/// `AgentFinalizeSummary` fields) never fail on legacy schema-1/2 cache index
/// files while preserving fail-closed Ed25519 signature rejection on tampered
/// `cache-index-v3.json` files.
pub const CACHE_INDEX_FILENAME: &str = "cache-index-v3.json";
const CACHE_INDEX_SIGN_DOMAIN: &[u8] = b"loam/cache-index/v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CachedBaseEntry {
    pub base_erofs_verity_digest: String,
    pub base_abi_id: String,
    pub finalize: AgentFinalizeSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CachedAppsEntry {
    pub apps_erofs_verity_digest: String,
    pub requires_base: String,
    pub m1_probe_elf_interp: String,
    pub m1_probe_needed: Vec<String>,
    pub m1_probe_verneed_count: usize,
}

/// Config cache entry stores ONLY the verified EROFS digest; `boot_critical_digest`
/// and `state_digest` are always derived from the current `RenderedConfig` (S1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CachedConfigEntry {
    pub config_erofs_verity_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProductCacheIndex {
    pub schema: u32,
    pub bases: BTreeMap<String, CachedBaseEntry>,
    pub apps: BTreeMap<String, CachedAppsEntry>,
    pub configs: BTreeMap<String, CachedConfigEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedProductCacheIndex {
    schema: u32,
    bases: BTreeMap<String, CachedBaseEntry>,
    apps: BTreeMap<String, CachedAppsEntry>,
    configs: BTreeMap<String, CachedConfigEntry>,
    signature: String,
}

impl Default for ProductCacheIndex {
    fn default() -> Self {
        Self {
            schema: CACHE_INDEX_SCHEMA,
            bases: BTreeMap::new(),
            apps: BTreeMap::new(),
            configs: BTreeMap::new(),
        }
    }
}

impl ProductCacheIndex {
    /// Loads and cryptographically authenticates `cache-index.json` against the
    /// host-only Ed25519 public key (S1). Missing files return an empty index;
    /// unsigned or tampered files fail closed.
    pub fn load_verified_from_scratch(path: &Path, pk: &[u8; 32]) -> Result<Self> {
        let confined = confine_scratch_file(path)?;
        match open_readonly_scratch_file(&confined) {
            Ok(mut file) => {
                let mut raw = Vec::new();
                file.read_to_end(&mut raw)?;
                Self::verify_signed_bytes(&raw, pk)
                    .with_context(|| format!("authenticating cache index {}", confined.display()))
            }
            Err(err) => {
                let is_not_found = err.chain().any(|e| {
                    e.downcast_ref::<std::io::Error>().map(std::io::Error::kind)
                        == Some(ErrorKind::NotFound)
                        || e.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT)
                });
                if is_not_found {
                    Ok(Self::default())
                } else {
                    Err(err).with_context(|| format!("loading cache index {}", confined.display()))
                }
            }
        }
    }

    pub fn to_signed_bytes(&self, sk: &[u8; 32]) -> Result<Vec<u8>> {
        ensure!(
            self.schema == CACHE_INDEX_SCHEMA,
            "unsupported product cache index schema {}",
            self.schema
        );
        let jcs = to_jcs_bytes(self)?;
        let signature = sign_domain_payload(CACHE_INDEX_SIGN_DOMAIN, &jcs, sk);
        let signed = SignedProductCacheIndex {
            schema: self.schema,
            bases: self.bases.clone(),
            apps: self.apps.clone(),
            configs: self.configs.clone(),
            signature,
        };
        serde_json::to_vec_pretty(&signed).context("serializing signed product cache index")
    }

    pub fn verify_signed_bytes(raw: &[u8], pk: &[u8; 32]) -> Result<Self> {
        let parsed: SignedProductCacheIndex =
            serde_json::from_slice(raw).context("parsing signed cache index JSON")?;
        ensure!(
            parsed.schema == CACHE_INDEX_SCHEMA,
            "unsupported product cache index schema {}",
            parsed.schema
        );
        let index = Self {
            schema: parsed.schema,
            bases: parsed.bases,
            apps: parsed.apps,
            configs: parsed.configs,
        };
        let jcs = to_jcs_bytes(&index)?;
        verify_domain_payload(CACHE_INDEX_SIGN_DOMAIN, &jcs, &parsed.signature, pk)
            .context("cache index Ed25519 signature verification failed")?;
        Ok(index)
    }

    pub fn save_signed_to_scratch(&self, path: &Path, sk: &[u8; 32]) -> Result<()> {
        let bytes = self.to_signed_bytes(sk)?;
        write_atomic_scratch_file(path, &bytes)?;
        Ok(())
    }
}

/// Canonical base-input fingerprint shared between `ProductCacheIndex` cache
/// keys and `RenderedConfig` / `BuildAttestation` (`M2_SPEC.md` §4.1, `S11`):
/// hashes manifest base settings, reviewed vendor baseline contents, pinned
/// Arch snapshot/repos/locked packages, staged `Cargo.toml`/`Cargo.lock`,
/// canonical source trees of `loam-core`/`loam-switch`/`loam-generator`, pinned
/// `rustup_offline_fixture` version & component SHA-256s, normalized Cargo
/// build flags, and the exact bytes of all 3 static trusted base units.
pub fn compute_base_inputs_fingerprint(
    linked: &LinkedHost,
    vendor_baseline: &VendorUnitsBaseline,
    workspace_dir: &Path,
    lock: &SeedLock,
    overrides: &BTreeMap<String, Vec<u8>>,
) -> Result<String> {
    let mut manifest_pkgs: Vec<&str> = linked.base_packages.iter().map(String::as_str).collect();
    manifest_pkgs.sort_unstable();

    let mut repos: Vec<(&str, &str, &str)> = lock
        .repos
        .iter()
        .map(|r| (r.name.as_str(), r.arch.as_str(), r.db_sha256.as_str()))
        .collect();
    repos.sort_unstable();

    let packages = sorted_locked_pkg_tuples(&lock.packages);
    let zfs_build_packages = sorted_locked_pkg_tuples(&lock.zfs_build_packages);

    let rustup_fixture = &lock.rustup_offline_fixture;
    let mut rust_components: Vec<(&str, &str, &str)> = rustup_fixture
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.filename.as_str(), c.sha256.as_str()))
        .collect();
    rust_components.sort_unstable();

    let ws_cargo_toml = fs::read(workspace_dir.join("Cargo.toml"))
        .context("reading Cargo.toml for base inputs fingerprint")?;
    let cargo_lock = fs::read(workspace_dir.join("Cargo.lock"))
        .context("reading Cargo.lock for base inputs fingerprint")?;

    let filter_overrides = |prefix: &str| -> BTreeMap<String, Vec<u8>> {
        overrides
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    let loam_core_tree_sha256 = hash_app_source_tree(
        workspace_dir,
        "crates/loam-core",
        &filter_overrides("crates/loam-core/"),
    )?;
    let loam_switch_tree_sha256 = hash_app_source_tree(
        workspace_dir,
        "crates/loam-switch",
        &filter_overrides("crates/loam-switch/"),
    )?;
    let loam_generator_tree_sha256 = hash_app_source_tree(
        workspace_dir,
        "crates/loam-generator",
        &filter_overrides("crates/loam-generator/"),
    )?;
    let loam_boot_tree_sha256 = hash_app_source_tree(
        workspace_dir,
        "crates/loam-boot",
        &filter_overrides("crates/loam-boot/"),
    )?;

    let baseline_sha256 = sha256_hex(&to_jcs_bytes(vendor_baseline)?);
    let static_units_map: BTreeMap<&str, String> = STATIC_TRUSTED_BASE_UNIT_TEXTS
        .iter()
        .map(|(name, body)| (*name, sha256_hex(body.as_bytes())))
        .collect();
    let static_units_sha256 = sha256_hex(&to_jcs_bytes(&static_units_map)?);

    let payload = serde_json::json!({
        "schema": 3,
        "target": linked.target,
        "distribution": linked.base_distribution,
        "kernel_package": linked.base_kernel_package,
        "expected_kernel_release": EXPECTED_KERNEL_RELEASE,
        "manifest_base_packages": manifest_pkgs,
        "vendor_units_baseline_sha256": baseline_sha256,
        "arch_snapshot_date": lock.arch_archive.snapshot_date,
        "repos": repos,
        "packages": packages,
        "zfs_build_packages": zfs_build_packages,
        "zfs": {
            "version": lock.zfs.version,
            "tarball_filename": lock.zfs.tarball_filename,
            "tarball_sha256": lock.zfs.tarball_sha256,
            "sig_sha256": lock.zfs.sig_sha256,
            "signing_key_fpr": lock.zfs.signing_key_fpr,
            "configure_flags": loam_core::zfs_compat::OPENZFS_CONFIGURE_FLAGS,
            "deterministic_env": loam_core::zfs_compat::OPENZFS_DETERMINISTIC_ENV,
            "module_zstd_args": loam_core::zfs_compat::OPENZFS_MODULE_ZSTD_ARGS,
        },
        "rust_toolchain": rustup_fixture.toolchain,
        "rust_components": rust_components,
        "workspace_cargo_toml_sha256": sha256_hex(&ws_cargo_toml),
        "cargo_lock_sha256": sha256_hex(&cargo_lock),
        "loam_core_tree_sha256": loam_core_tree_sha256,
        "loam_switch_tree_sha256": loam_switch_tree_sha256,
        "loam_generator_tree_sha256": loam_generator_tree_sha256,
        "loam_boot_tree_sha256": loam_boot_tree_sha256,
        "static_trusted_units_sha256": static_units_sha256,
        "normalized_base_cargo_flags": [
            "CARGO_PROFILE=release",
            "CARGO_INCREMENTAL=0",
            "LOCKED=1",
            "FROZEN=1",
            "OFFLINE=1",
            "REMAP=/mnt/loam-build/src=/loam-src",
            "REMAP=/mnt/loam-build/cargo-home=/loam-cargo",
            "TARGET=x86_64-linux-gnu",
        ],
    });
    Ok(format!("sha256:{}", sha256_hex(&to_jcs_bytes(&payload)?)))
}

type LockedPkgTuple<'a> = (
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
);

fn sorted_locked_pkg_tuples(pkgs: &[crate::lock::LockedPackage]) -> Vec<LockedPkgTuple<'_>> {
    let mut out: Vec<LockedPkgTuple<'_>> = pkgs
        .iter()
        .map(|p| {
            (
                p.repo.as_str(),
                p.arch.as_str(),
                p.name.as_str(),
                p.version.as_str(),
                p.filename.as_str(),
                p.sha256.as_str(),
                p.pgpsig_sha256.as_str(),
            )
        })
        .collect();
    out.sort_unstable();
    out
}

/// Computes the deterministic `base` product cache key (`M2_SPEC.md` §4.1),
/// embedding the shared canonical [`compute_base_inputs_fingerprint`] (`S11`)
/// alongside builder appliance and compiler identity.
pub fn compute_base_cache_key(
    linked: &LinkedHost,
    lock: &SeedLock,
    vendor_baseline: &VendorUnitsBaseline,
    staged_workspace_dir: &Path,
    loam_agent_sha256: &str,
) -> Result<String> {
    compute_base_cache_key_with_overrides(
        linked,
        lock,
        vendor_baseline,
        staged_workspace_dir,
        loam_agent_sha256,
        &BTreeMap::new(),
    )
}

fn compute_base_cache_key_with_overrides(
    linked: &LinkedHost,
    lock: &SeedLock,
    vendor_baseline: &VendorUnitsBaseline,
    staged_workspace_dir: &Path,
    loam_agent_sha256: &str,
    overrides: &BTreeMap<String, Vec<u8>>,
) -> Result<String> {
    let base_inputs_fingerprint = compute_base_inputs_fingerprint(
        linked,
        vendor_baseline,
        staged_workspace_dir,
        lock,
        overrides,
    )?;

    let payload = serde_json::json!({
        "schema": 2,
        "compiler_version": lock.builder.compiler_version,
        "loam_pkg_version": env!("CARGO_PKG_VERSION"),
        "composefs_rs_version": lock.builder.composefs_rs_version,
        "builder_image_sha256": lock.builder.appliance_image_sha256,
        "loam_agent_sha256": loam_agent_sha256,
        "base_inputs_fingerprint": base_inputs_fingerprint,
    });
    Ok(format!("sha256:{}", sha256_hex(&to_jcs_bytes(&payload)?)))
}

/// Computes the deterministic `apps` product cache key strictly from the staged
/// workspace snapshot passed to the builder (never the live checkout, S2):
/// hashes builder/compiler identity, target, **`base.abi_id`**, locked
/// `Cargo.lock` & `rustc_version` (`M1_SPEC.md` §4.2), rust components,
/// normalized build environment, declared apps, AND canonical source-tree
/// digest of `crates/m1-probe-svc/` (with any in-memory source overrides).
pub fn compute_apps_cache_key(
    linked: &LinkedHost,
    lock: &SeedLock,
    base_abi_id: &str,
    staged_workspace_dir: &Path,
    loam_agent_sha256: &str,
    source_overrides: &BTreeMap<String, Vec<u8>>,
) -> Result<String> {
    lock.validate_workspace_apps(&linked.apps, staged_workspace_dir)?;
    let cargo_lock_bytes = fs::read(staged_workspace_dir.join("Cargo.lock"))
        .context("reading staged Cargo.lock for apps cache key")?;
    let ws_cargo_toml_bytes = fs::read(staged_workspace_dir.join("Cargo.toml"))
        .context("reading staged Cargo.toml for apps cache key")?;

    let source_tree_sha256 = hash_app_source_tree(
        staged_workspace_dir,
        "crates/m1-probe-svc",
        source_overrides,
    )?;

    let mut rust_components: Vec<(&str, &str, &str)> = lock
        .rustup_offline_fixture
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.filename.as_str(), c.sha256.as_str()))
        .collect();
    rust_components.sort_unstable();

    let apps: Vec<(&str, &str, &str)> = linked
        .apps
        .iter()
        .map(|(name, spec)| (name.as_str(), spec.source.as_str(), spec.binary.as_str()))
        .collect();

    let payload = serde_json::json!({
        "schema": 1,
        "compiler_version": lock.builder.compiler_version,
        "loam_pkg_version": env!("CARGO_PKG_VERSION"),
        "composefs_rs_version": lock.builder.composefs_rs_version,
        "builder_image_sha256": lock.builder.appliance_image_sha256,
        "loam_agent_sha256": loam_agent_sha256,
        "target": linked.target,
        "base_abi_id": base_abi_id,
        "rust_toolchain": lock.rustup_offline_fixture.toolchain,
        "rust_components": rust_components,
        "cargo_lock_sha256": sha256_hex(&cargo_lock_bytes),
        "workspace_cargo_toml_sha256": sha256_hex(&ws_cargo_toml_bytes),
        "source_tree_sha256": source_tree_sha256,
        "normalized_build_env": [
            "CARGO_PROFILE=release",
            "FROZEN=1",
            "OFFLINE=1",
            "TARGET=x86_64-linux-gnu",
        ],
        "declared_apps": apps,
    });
    Ok(format!("sha256:{}", sha256_hex(&to_jcs_bytes(&payload)?)))
}

/// Computes the deterministic `config` product cache key directly from the
/// rendered config tree & host-computed EROFS fs-verity digest.
pub fn compute_config_cache_key(rendered: &RenderedConfig) -> Result<String> {
    let payload = serde_json::json!({
        "schema": 1,
        "config_erofs_verity_digest": rendered.config_erofs_verity_digest,
        "config_tree_sha256": rendered.config_tree_sha256,
        "boot_critical_digest": rendered.boot_critical_digest,
        "state_digest": rendered.state_digest,
    });
    Ok(format!("sha256:{}", sha256_hex(&to_jcs_bytes(&payload)?)))
}

/// Hashes every regular file under `workspace_dir/<crate_rel>` into a canonical
/// sorted map `(workspace_rel_path -> sha256)`, overlaying any `overrides`
/// (keyed by workspace-relative path such as `"crates/m1-probe-svc/src/main.rs"`).
pub fn hash_app_source_tree(
    workspace_dir: &Path,
    crate_rel: &str,
    overrides: &BTreeMap<String, Vec<u8>>,
) -> Result<String> {
    let mut file_hashes = BTreeMap::<String, String>::new();
    let crate_root = workspace_dir.join(crate_rel);
    collect_regular_file_hashes(workspace_dir, &crate_root, &mut file_hashes)?;
    for (rel, bytes) in overrides {
        ensure!(
            rel.starts_with(&format!("{crate_rel}/")),
            "source override '{rel}' outside '{crate_rel}/'"
        );
        file_hashes.insert(rel.clone(), sha256_hex(bytes));
    }
    ensure!(
        !file_hashes.is_empty(),
        "app source tree '{}' contains zero files",
        crate_root.display()
    );
    Ok(format!(
        "sha256:{}",
        sha256_hex(&to_jcs_bytes(&file_hashes)?)
    ))
}

fn collect_regular_file_hashes(
    workspace_dir: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "target" {
            continue;
        }
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).with_context(|| format!("lstat {}", path.display()))?;
        ensure!(
            !meta.file_type().is_symlink(),
            "unexpected symlink inside app source tree: {}",
            path.display()
        );
        if meta.file_type().is_dir() {
            collect_regular_file_hashes(workspace_dir, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = path
                .strip_prefix(workspace_dir)
                .context("stripping workspace prefix")?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            out.insert(rel, sha256_hex(&bytes));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linker::compile_manifest_str;
    use crate::render::render_config;
    use loam_core::seed::generate_ed25519_keypair;

    #[test]
    fn load_missing_cache_index_returns_empty_default() {
        let (_, pk) = generate_ed25519_keypair().unwrap();
        let missing = Path::new(crate::scratch::MANDATED_SCRATCH_ROOT).join(format!(
            "nonexistent-cache-index-{}.json",
            std::process::id()
        ));
        let idx = ProductCacheIndex::load_verified_from_scratch(&missing, &pk)
            .expect("missing returns default");
        assert!(idx.bases.is_empty() && idx.apps.is_empty() && idx.configs.is_empty());
    }

    #[test]
    fn signed_cache_index_rejects_tampered_apps_binding_and_wrong_key() {
        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let (_, other_pk) = generate_ed25519_keypair().unwrap();
        let mut idx = ProductCacheIndex::default();
        idx.apps.insert(
            "sha256:newkey".into(),
            CachedAppsEntry {
                apps_erofs_verity_digest: format!("fsverity-sha256:{}", "a".repeat(64)),
                requires_base: format!("sha256:{}", "1".repeat(64)),
                m1_probe_elf_interp: "/lib64/ld-linux-x86-64.so.2".into(),
                m1_probe_needed: vec!["libc.so.6".into()],
                m1_probe_verneed_count: 1,
            },
        );
        let bytes = idx.to_signed_bytes(&sk).unwrap();
        let roundtrip = ProductCacheIndex::verify_signed_bytes(&bytes, &pk).unwrap();
        assert_eq!(roundtrip, idx);

        // Wrong public key rejected.
        assert!(ProductCacheIndex::verify_signed_bytes(&bytes, &other_pk).is_err());

        // Substituting an older apps digest without re-signing rejected (S1).
        let tampered = String::from_utf8(bytes)
            .unwrap()
            .replace(&"a".repeat(64), &"b".repeat(64));
        assert!(ProductCacheIndex::verify_signed_bytes(tampered.as_bytes(), &pk).is_err());
    }

    #[test]
    fn app_source_and_base_abi_invalidate_apps_cache_key_only() {
        let ws_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let manifest_src = include_str!("../../../fixtures/m1-host.toml");
        let lock_path = ws_root.join("fixtures/seed.lock");
        let baseline_path = ws_root.join("fixtures/vendor-units.lock.toml");

        let linked = compile_manifest_str("fixtures/m1-host.toml", manifest_src).expect("compile");
        let rendered = render_config(&linked).expect("render");
        let (lock, _, _) = SeedLock::from_file(&lock_path).expect("lock");
        let baseline: VendorUnitsBaseline =
            toml::from_str(&fs::read_to_string(&baseline_path).expect("baseline")).expect("parse");

        let agent_hash_a = "a".repeat(64);
        let agent_hash_b = "b".repeat(64);
        let abi_a = format!("sha256:{}", "1".repeat(64));
        let abi_b = format!("sha256:{}", "2".repeat(64));

        let base_a =
            compute_base_cache_key(&linked, &lock, &baseline, ws_root, &agent_hash_a).unwrap();
        let base_a_again =
            compute_base_cache_key(&linked, &lock, &baseline, ws_root, &agent_hash_a).unwrap();
        let base_agent_b =
            compute_base_cache_key(&linked, &lock, &baseline, ws_root, &agent_hash_b).unwrap();
        assert_eq!(base_a, base_a_again);
        assert_ne!(base_a, base_agent_b);

        // Editing loam-switch, loam-generator, loam-boot, or loam-core MUST invalidate base cache key (M2_SPEC §4.1, M3_SPEC §3.2).
        for base_src in [
            "crates/loam-switch/src/main.rs",
            "crates/loam-generator/src/main.rs",
            "crates/loam-boot/src/main.rs",
            "crates/loam-core/src/lib.rs",
            "crates/loam-core/src/units_manifest.rs",
        ] {
            let mut ov = BTreeMap::new();
            ov.insert(base_src.to_string(), b"// modified base source\n".to_vec());
            let base_mod = compute_base_cache_key_with_overrides(
                &linked,
                &lock,
                &baseline,
                ws_root,
                &agent_hash_a,
                &ov,
            )
            .unwrap();
            assert_ne!(
                base_a, base_mod,
                "editing {base_src} must invalidate base cache key"
            );
        }

        let cfg_a = compute_config_cache_key(&rendered).unwrap();
        let empty = BTreeMap::new();
        let apps_a =
            compute_apps_cache_key(&linked, &lock, &abi_a, ws_root, &agent_hash_a, &empty).unwrap();
        let apps_abi_b =
            compute_apps_cache_key(&linked, &lock, &abi_b, ws_root, &agent_hash_a, &empty).unwrap();
        assert_ne!(apps_a, apps_abi_b, "base_abi_id must invalidate apps key");

        let mut edited = BTreeMap::new();
        edited.insert(
            "crates/m1-probe-svc/src/main.rs".to_string(),
            b"// modified m1-probe-svc source\n".to_vec(),
        );
        let apps_edited =
            compute_apps_cache_key(&linked, &lock, &abi_a, ws_root, &agent_hash_a, &edited)
                .unwrap();
        assert_ne!(
            apps_a, apps_edited,
            "source-tree edit without Cargo.lock change must invalidate apps key"
        );
        assert_eq!(
            base_a,
            compute_base_cache_key_with_overrides(
                &linked,
                &lock,
                &baseline,
                ws_root,
                &agent_hash_a,
                &edited
            )
            .unwrap(),
            "m1-probe-svc-only edit must NOT invalidate base cache key (E3)"
        );
        assert_eq!(cfg_a, compute_config_cache_key(&rendered).unwrap());

        // S5: mismatched Cargo.lock pin is rejected.
        let mut bad_lock = lock;
        bad_lock.apps.get_mut("m1-probe").unwrap().cargo_lock_sha256 = "0".repeat(64);
        assert!(
            compute_apps_cache_key(&linked, &bad_lock, &abi_a, ws_root, &agent_hash_a, &empty)
                .is_err()
        );
    }

    #[test]
    fn base_inputs_fingerprint_tracks_arch_snapshot_repos_and_locked_packages() {
        let ws_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let manifest_src = include_str!("../../../fixtures/m1-host.toml");
        let linked = compile_manifest_str("fixtures/m1-host.toml", manifest_src).expect("compile");
        let (lock, _, _) = SeedLock::from_file(&ws_root.join("fixtures/seed.lock")).expect("lock");
        let baseline = &linked.vendor_units_baseline;

        let fp_orig =
            compute_base_inputs_fingerprint(&linked, baseline, ws_root, &lock, &BTreeMap::new())
                .unwrap();

        let mut lock_snap = lock.clone();
        lock_snap.arch_archive.snapshot_date = "2026-12-29".into();
        let fp_snap = compute_base_inputs_fingerprint(
            &linked,
            baseline,
            ws_root,
            &lock_snap,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_ne!(
            fp_orig, fp_snap,
            "arch snapshot date must change base_inputs_fingerprint"
        );

        let mut lock_repo = lock.clone();
        lock_repo.repos[0].db_sha256 = "0".repeat(64);
        let fp_repo = compute_base_inputs_fingerprint(
            &linked,
            baseline,
            ws_root,
            &lock_repo,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_ne!(
            fp_orig, fp_repo,
            "repo db_sha256 must change base_inputs_fingerprint"
        );

        let mut lock_repo_arch = lock.clone();
        lock_repo_arch.repos[0].arch = "aarch64".into();
        let fp_repo_arch = compute_base_inputs_fingerprint(
            &linked,
            baseline,
            ws_root,
            &lock_repo_arch,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_ne!(
            fp_orig, fp_repo_arch,
            "repo arch must change base_inputs_fingerprint"
        );

        let mut lock_pkg_arch = lock.clone();
        lock_pkg_arch.packages[0].arch = "aarch64".into();
        let fp_pkg_arch = compute_base_inputs_fingerprint(
            &linked,
            baseline,
            ws_root,
            &lock_pkg_arch,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_ne!(
            fp_orig, fp_pkg_arch,
            "package arch must change base_inputs_fingerprint"
        );

        let mut lock_pkg = lock.clone();
        lock_pkg.packages[0].sha256 = "0".repeat(64);
        let fp_pkg = compute_base_inputs_fingerprint(
            &linked,
            baseline,
            ws_root,
            &lock_pkg,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_ne!(
            fp_orig, fp_pkg,
            "locked package sha256 must change base_inputs_fingerprint"
        );
    }

    #[test]
    fn base_inputs_fingerprint_tracks_zfs_source_and_build_packages() {
        let ws_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let manifest_src = include_str!("../../../fixtures/m1-host.toml");
        let linked = compile_manifest_str("fixtures/m1-host.toml", manifest_src).expect("compile");
        let (lock, _, _) = SeedLock::from_file(&ws_root.join("fixtures/seed.lock")).expect("lock");
        let baseline = &linked.vendor_units_baseline;
        let fp_orig =
            compute_base_inputs_fingerprint(&linked, baseline, ws_root, &lock, &BTreeMap::new())
                .unwrap();

        let mut lock_zfs_sha = lock.clone();
        lock_zfs_sha.zfs.tarball_sha256 = "0".repeat(64);
        assert_ne!(
            fp_orig,
            compute_base_inputs_fingerprint(
                &linked,
                baseline,
                ws_root,
                &lock_zfs_sha,
                &BTreeMap::new()
            )
            .unwrap(),
            "zfs.tarball_sha256 must change base_inputs_fingerprint"
        );

        let mut lock_zfs_ver = lock.clone();
        lock_zfs_ver.zfs.version = "2.4.6".into();
        assert_ne!(
            fp_orig,
            compute_base_inputs_fingerprint(
                &linked,
                baseline,
                ws_root,
                &lock_zfs_ver,
                &BTreeMap::new()
            )
            .unwrap(),
            "zfs.version must change base_inputs_fingerprint"
        );

        let mut lock_zfs_bld = lock;
        lock_zfs_bld.zfs_build_packages[0].sha256 = "0".repeat(64);
        assert_ne!(
            fp_orig,
            compute_base_inputs_fingerprint(
                &linked,
                baseline,
                ws_root,
                &lock_zfs_bld,
                &BTreeMap::new()
            )
            .unwrap(),
            "zfs_build_package sha256 must change base_inputs_fingerprint"
        );
    }
}
