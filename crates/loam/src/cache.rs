use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use loam_core::jcs::to_jcs_bytes;
use loam_core::rpc::AgentFinalizeSummary;
use loam_core::seed::{sha256_hex, sign_domain_payload, verify_domain_payload};
use loam_core::vendor_units::VendorUnitsBaseline;
use serde::{Deserialize, Serialize};

use crate::builder::EXPECTED_KERNEL_RELEASE;
use crate::ir::LinkedHost;
use crate::render::RenderedConfig;
use crate::scratch::{confine_scratch_file, open_readonly_scratch_file, write_atomic_scratch_file};
use crate::seed_lock::SeedLock;

const CACHE_INDEX_SCHEMA: u32 = 1;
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

/// Computes the deterministic `base` product cache key hashing compiler/tooling
/// identity, target, pinned Arch Archive snapshot + complete package closure,
/// manifest `base.packages`, reviewed vendor systemd baseline, and `loam-agent`.
pub fn compute_base_cache_key(
    linked: &LinkedHost,
    lock: &SeedLock,
    vendor_baseline: &VendorUnitsBaseline,
    loam_agent_sha256: &str,
) -> Result<String> {
    let mut repos: Vec<(&str, &str)> = lock
        .repos
        .iter()
        .map(|r| (r.name.as_str(), r.db_sha256.as_str()))
        .collect();
    repos.sort_unstable();

    let mut packages: Vec<(&str, &str, &str, &str, &str, &str)> = lock
        .packages
        .iter()
        .map(|p| {
            (
                p.repo.as_str(),
                p.name.as_str(),
                p.version.as_str(),
                p.filename.as_str(),
                p.sha256.as_str(),
                p.pgpsig_sha256.as_str(),
            )
        })
        .collect();
    packages.sort_unstable();

    let mut manifest_pkgs: Vec<&str> = linked.base_packages.iter().map(String::as_str).collect();
    manifest_pkgs.sort_unstable();

    let baseline_jcs = to_jcs_bytes(vendor_baseline)?;
    let baseline_sha256 = sha256_hex(&baseline_jcs);

    let payload = serde_json::json!({
        "schema": 1,
        "compiler_version": lock.builder.compiler_version,
        "loam_pkg_version": env!("CARGO_PKG_VERSION"),
        "composefs_rs_version": lock.builder.composefs_rs_version,
        "builder_image_sha256": lock.builder.appliance_image_sha256,
        "loam_agent_sha256": loam_agent_sha256,
        "target": linked.target,
        "distribution": "arch",
        "kernel_package": linked.base_kernel_package,
        "expected_kernel_release": EXPECTED_KERNEL_RELEASE,
        "arch_snapshot_date": lock.arch_archive.snapshot_date,
        "repos": repos,
        "packages": packages,
        "manifest_base_packages": manifest_pkgs,
        "vendor_units_baseline_sha256": baseline_sha256,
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

        let base_a = compute_base_cache_key(&linked, &lock, &baseline, &agent_hash_a).unwrap();
        let base_a_again =
            compute_base_cache_key(&linked, &lock, &baseline, &agent_hash_a).unwrap();
        let base_agent_b =
            compute_base_cache_key(&linked, &lock, &baseline, &agent_hash_b).unwrap();
        assert_eq!(base_a, base_a_again);
        assert_ne!(base_a, base_agent_b);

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
            compute_base_cache_key(&linked, &lock, &baseline, &agent_hash_a).unwrap()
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
}
