use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use composefs::INLINE_CONTENT_MAX_V0;
use composefs::erofs::writer::{ValidatedFileSystem, mkfs_erofs};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue, compute_verity};
use composefs::tree::{Directory, FileSystem, Inode, LeafContent, RegularFile, Stat};
use loam_core::etc_reconcile::{ETC_MANIFEST_SCHEMA, EtcManifest, EtcManifestEntry};
use loam_core::jcs::to_jcs_bytes;
use loam_core::manifests::BOOT_CRITICAL_MASKS;
use loam_core::seed::sha256_hex;
use loam_core::state_contract::{STATE_CONTRACTS_FORMAT, StateContractsFile, compute_state_digest};
use loam_core::units_manifest::{UNITS_MANIFEST_SCHEMA, UnitsManifest, validate_units_manifest};
use loam_core::vendor_units::VendorUnitsIndex;
use serde::Serialize;

use crate::builder::EXPECTED_KERNEL_RELEASE;
use crate::cache::compute_base_inputs_fingerprint;
use crate::diag::contains_forbidden_secret_marker;
use crate::ir::{AccountUserSpec, LinkedHost, ResourceBody, StateContractSpec, UnitSpec};
use crate::modules::{boot_inv, health};
use crate::schema::AppSpec;
use crate::seed_lock::SeedLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedFile {
    pub mode: u32,
    pub content: Vec<u8>,
}

/// Pure deterministic host config tree rendered from a validated `LinkedHost`.
/// Contains normalized sorted paths, explicit POSIX modes, canonical RFC 8785
/// JCS JSON, the exact `composefs` EROFS `fsverity-sha256` digest, and zero
/// `/opt/loam/apps/<digest>` literals or secret markers (`I1`, `I8`, `I12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedConfig {
    pub host_name: String,
    pub target: String,
    pub files: BTreeMap<String, RenderedFile>,
    pub config_tree_sha256: String,
    pub config_erofs_verity_digest: String,
    pub boot_critical_digest: String,
    pub state_digest: String,
    pub base_inputs_digest: String,
    /// Full build-bound `base_inputs_digest` (manifest + vendor baseline +
    /// selected `seed.lock` + workspace sources) populated ONLY by
    /// [`render_config_with_base_inputs`] (`S11`, `R2-5`). Required to verify
    /// a signed `build-attestation.json`.
    pub build_base_inputs_digest: Option<String>,
    pub apps_inputs_digest: String,
    pub apps: BTreeMap<String, AppSpec>,
    pub boot_blockers: Vec<String>,
    pub state_contracts: BTreeMap<String, StateContractSpec>,
    pub units: BTreeMap<String, UnitSpec>,
}

/// Pure deterministic render without reading any build checkout or ambient
/// `seed.lock` (`R2-5`). Used by standalone `loam check` and manifest-only
/// `loam plan`.
pub fn render_config(linked: &LinkedHost) -> Result<RenderedConfig> {
    let manifest_base_inputs = compute_manifest_only_base_inputs_digest(linked)?;
    render_config_inner(linked, manifest_base_inputs, None)
}

/// Renders deterministic host config bound to an explicit workspace snapshot
/// and selected [`SeedLock`] so `base_inputs_digest` / `build_base_inputs_digest`
/// share one canonical fingerprint with `ProductCacheIndex` and
/// `BuildAttestation` (`S11`, `R2-5`).
pub fn render_config_with_base_inputs(
    linked: &LinkedHost,
    workspace_dir: &Path,
    lock: &SeedLock,
) -> Result<RenderedConfig> {
    let full = compute_base_inputs_fingerprint(
        linked,
        &linked.vendor_units_baseline,
        workspace_dir,
        lock,
        &BTreeMap::new(),
    )?;
    render_config_inner(linked, full.clone(), Some(full))
}

fn compute_manifest_only_base_inputs_digest(linked: &LinkedHost) -> Result<String> {
    let mut pkgs: Vec<&str> = linked.base_packages.iter().map(String::as_str).collect();
    pkgs.sort_unstable();
    let baseline_sha = sha256_hex(&to_jcs_bytes(&linked.vendor_units_baseline)?);
    let payload = serde_json::json!({
        "schema": 2,
        "scope": "manifest_only",
        "target": linked.target,
        "distribution": linked.base_distribution,
        "kernel_package": linked.base_kernel_package,
        "expected_kernel_release": EXPECTED_KERNEL_RELEASE,
        "manifest_base_packages": pkgs,
        "vendor_units_baseline_sha256": baseline_sha,
    });
    Ok(format!("sha256:{}", sha256_hex(&to_jcs_bytes(&payload)?)))
}

fn render_config_inner(
    linked: &LinkedHost,
    base_inputs_digest: String,
    build_base_inputs_digest: Option<String>,
) -> Result<RenderedConfig> {
    let mut files: BTreeMap<String, RenderedFile> = BTreeMap::new();
    let (host_json, accounts_json, state_contracts_json) =
        render_core_json_files(linked, &mut files)?;

    let mut boot_critical_etc: BTreeMap<String, String> = BTreeMap::new();
    let mut live_etc_entries: BTreeMap<String, EtcManifestEntry> = BTreeMap::new();
    let mut units: BTreeMap<String, UnitSpec> = BTreeMap::new();
    collect_resource_files(
        linked,
        &mut files,
        &mut boot_critical_etc,
        &mut live_etc_entries,
        &mut units,
    )?;
    render_runners_json(&units, &mut files)?;
    render_units_manifest_json(&units, &linked.vendor_units_index, &mut files)?;
    render_etc_manifest_json(&mut files, live_etc_entries)?;

    verify_rendered_file_invariants(&files)?;

    let config_tree_sha256 = hash_rendered_tree(&files)?;
    let (_erofs, config_erofs_verity_digest) = render_config_erofs(&files)?;

    let boot_critical_payload = to_jcs_bytes(&serde_json::json!({
        "host": String::from_utf8_lossy(&host_json),
        "accounts": String::from_utf8_lossy(&accounts_json),
        "boot_critical_etc": boot_critical_etc,
    }))?;
    let boot_critical_digest = format!("sha256:{}", sha256_hex(&boot_critical_payload));

    let state_digest = compute_state_digest(&accounts_json, &state_contracts_json)?;
    let apps_inputs_digest = format!("sha256:{}", sha256_hex(&to_jcs_bytes(&linked.apps)?));

    Ok(RenderedConfig {
        host_name: linked.host_name.clone(),
        target: linked.target.clone(),
        files,
        config_tree_sha256,
        config_erofs_verity_digest,
        boot_critical_digest,
        state_digest,
        base_inputs_digest,
        build_base_inputs_digest,
        apps_inputs_digest,
        apps: linked.apps.clone(),
        boot_blockers: linked.boot_blockers.clone(),
        state_contracts: linked.state_contracts.clone(),
        units,
    })
}

/// Builds the exact deterministic `composefs` EROFS image for a rendered
/// config tree (epoch-0 mtime, uid=0, gid=0, exact POSIX modes, inline vs.
/// external fs-verity threshold matching `composefs = "=0.10.1"`) and returns
/// `(erofs_bytes, "fsverity-sha256:<hex>")`.
pub fn render_config_erofs(files: &BTreeMap<String, RenderedFile>) -> Result<(Vec<u8>, String)> {
    let dir_stat = Stat {
        st_mode: 0o755,
        st_uid: 0,
        st_gid: 0,
        st_mtim_sec: 0,
        st_mtim_nsec: 0,
        xattrs: BTreeMap::new(),
    };
    let mut fs = FileSystem::<Sha256HashValue>::new(dir_stat.clone());

    for (rel_path, file) in files {
        let segments: Vec<&str> = rel_path.split('/').collect();
        ensure!(
            !segments.is_empty()
                && segments
                    .iter()
                    .all(|s| !s.is_empty() && *s != "." && *s != ".."),
            "invalid rendered config relative path '{rel_path}'"
        );
        let reg = if file.content.len() <= INLINE_CONTENT_MAX_V0 {
            RegularFile::Inline(file.content.clone().into_boxed_slice())
        } else {
            let obj_digest = compute_verity::<Sha256HashValue>(&file.content);
            RegularFile::External(obj_digest, file.content.len() as u64)
        };
        let leaf_stat = Stat {
            st_mode: file.mode & 0o7777,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        };
        let leaf_id = fs.push_leaf(leaf_stat, LeafContent::Regular(reg));

        let mut cur_dir = &mut fs.root;
        for seg in &segments[..segments.len() - 1] {
            let seg_os = OsStr::new(seg);
            if cur_dir.lookup(seg_os).is_none() {
                cur_dir.insert(
                    seg_os,
                    Inode::Directory(Box::new(Directory::new(dir_stat.clone()))),
                );
            }
            cur_dir = cur_dir.get_directory_mut(seg_os).with_context(|| {
                format!("rendered config path collision: '{seg}' in '{rel_path}'")
            })?;
        }
        let fname = OsStr::new(segments[segments.len() - 1]);
        ensure!(
            cur_dir.lookup(fname).is_none(),
            "rendered config EROFS path collision at '{rel_path}'"
        );
        cur_dir.insert(fname, Inode::leaf(leaf_id));
    }

    let validated =
        ValidatedFileSystem::new(fs).context("validating rendered config composefs tree")?;
    let erofs = mkfs_erofs(&validated);
    let verity = compute_verity::<Sha256HashValue>(&erofs);
    Ok((
        erofs.into_vec(),
        format!("fsverity-sha256:{}", verity.to_hex()),
    ))
}

fn verify_rendered_file_invariants(files: &BTreeMap<String, RenderedFile>) -> Result<()> {
    for (rel, file) in files {
        let text = std::str::from_utf8(&file.content)
            .with_context(|| format!("rendered config file '{rel}' is not UTF-8"))?;
        ensure!(
            !text.contains("/opt/loam/apps/"),
            "rendered config file '{rel}' leaked an opaque /opt/loam/apps/ literal (I12)"
        );
        ensure!(
            !contains_forbidden_secret_marker(text),
            "rendered config file '{rel}' contains forbidden plaintext secret marker (I8)"
        );
    }
    Ok(())
}

fn insert_unique_file(
    files: &mut BTreeMap<String, RenderedFile>,
    rel_path: String,
    file: RenderedFile,
) -> Result<()> {
    ensure!(
        !files.contains_key(&rel_path),
        "rendered config output-path collision at '{rel_path}'"
    );
    files.insert(rel_path, file);
    Ok(())
}

fn render_core_json_files(
    linked: &LinkedHost,
    files: &mut BTreeMap<String, RenderedFile>,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let host_json = to_jcs_bytes(&serde_json::json!({
        "name": linked.host_name,
        "machine_id": linked.machine_id,
    }))?;
    insert_unique_file(
        files,
        "host.json".into(),
        RenderedFile {
            mode: 0o644,
            content: host_json.clone(),
        },
    )?;

    let (groups, users) = extract_accounts(linked);
    let accounts_json = to_jcs_bytes(&serde_json::json!({
        "groups": groups,
        "users": users,
    }))?;
    insert_unique_file(
        files,
        "accounts.json".into(),
        RenderedFile {
            mode: 0o644,
            content: accounts_json.clone(),
        },
    )?;

    let state_contracts_json = to_jcs_bytes(&StateContractsFile {
        format: STATE_CONTRACTS_FORMAT,
        contracts: linked.state_contracts.clone(),
    })?;
    insert_unique_file(
        files,
        "state-contracts.json".into(),
        RenderedFile {
            mode: 0o644,
            content: state_contracts_json.clone(),
        },
    )?;

    // Render live deployment & runtime host settings (`timezone`, `confirm_seconds`)
    // so edits to either change config identity and classify `live` (R2-8).
    let deploy_json = to_jcs_bytes(&serde_json::json!({
        "format": 1,
        "confirm_seconds": linked.confirm_seconds,
        "timezone": linked.timezone,
    }))?;
    insert_unique_file(
        files,
        "deploy.json".into(),
        RenderedFile {
            mode: 0o644,
            content: deploy_json,
        },
    )?;

    Ok((host_json, accounts_json, state_contracts_json))
}

fn collect_resource_files(
    linked: &LinkedHost,
    files: &mut BTreeMap<String, RenderedFile>,
    boot_critical_etc: &mut BTreeMap<String, String>,
    live_etc_entries: &mut BTreeMap<String, EtcManifestEntry>,
    units: &mut BTreeMap<String, UnitSpec>,
) -> Result<()> {
    for res in linked.resources.values() {
        match &res.body {
            ResourceBody::EtcFile(etc) => {
                let rel = map_etc_to_config_rel(&etc.path);
                let content = etc.content.as_bytes().to_vec();
                if etc.boot_critical {
                    boot_critical_etc.insert(etc.path.clone(), etc.content.clone());
                } else {
                    let etc_rel = etc
                        .path
                        .strip_prefix("/etc/")
                        .with_context(|| format!("EtcFile '{}' missing /etc/ prefix", etc.path))?
                        .to_string();
                    live_etc_entries.insert(
                        etc_rel,
                        EtcManifestEntry {
                            config_rel_path: rel.clone(),
                            mode: etc.mode,
                            sha256: sha256_hex(&content),
                        },
                    );
                }
                insert_unique_file(
                    files,
                    rel,
                    RenderedFile {
                        mode: etc.mode,
                        content,
                    },
                )?;
            }
            ResourceBody::Unit(u) => {
                units.insert(u.name.clone(), u.clone());
            }
            _ => {}
        }
    }
    Ok(())
}

/// Renders deterministic runner unit definitions into `runners.json` so edits
/// to runner repository, account, or timeouts produce a real config change and
/// classify `live` with `next-start` handling rather than `no-deploy` (S9).
fn render_runners_json(
    units: &BTreeMap<String, UnitSpec>,
    files: &mut BTreeMap<String, RenderedFile>,
) -> Result<()> {
    let runners: Vec<serde_json::Value> = units
        .values()
        .filter(|u| u.is_runner)
        .map(|u| {
            serde_json::json!({
                "name": u.name,
                "description": u.description,
                "user": u.user,
                "inert": u.inert,
                "restart_policy": u.restart_policy,
                "timeout_stop_secs": u.timeout_stop_secs,
                "timeout_abort_secs": u.timeout_abort_secs,
            })
        })
        .collect();
    let content = to_jcs_bytes(&serde_json::json!({
        "format": 1,
        "runners": runners,
    }))?;
    insert_unique_file(
        files,
        "runners.json".into(),
        RenderedFile {
            mode: 0o644,
            content,
        },
    )
}

/// Renders the single authoritative `units-manifest.json` (`M2_SPEC.md` §5.1)
/// consumed by `loam-generator`, `loam-switch`, Tier 2, and `loam-init`
/// (replacing M1's separate `app-service.json`).
fn render_units_manifest_json(
    units: &BTreeMap<String, UnitSpec>,
    vendor_index: &VendorUnitsIndex,
    files: &mut BTreeMap<String, RenderedFile>,
) -> Result<()> {
    let managed_units = units
        .values()
        .map(UnitSpec::to_managed_unit_entry)
        .collect();
    let mut masks: Vec<String> = BOOT_CRITICAL_MASKS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    masks.sort();
    let manifest = UnitsManifest {
        schema: UNITS_MANIFEST_SCHEMA,
        units: managed_units,
        masks,
    };
    validate_units_manifest(&manifest, vendor_index)
        .context("validating rendered units-manifest.json")?;
    let content = to_jcs_bytes(&manifest)?;
    insert_unique_file(
        files,
        "units-manifest.json".into(),
        RenderedFile {
            mode: 0o644,
            content,
        },
    )
}

/// Renders the authoritative live `/etc` symlink manifest `etc-manifest.json`
/// (`M2_SPEC.md` §5.1 & §5.3) covering all live-managed `/etc` projections.
fn render_etc_manifest_json(
    files: &mut BTreeMap<String, RenderedFile>,
    mut entries: BTreeMap<String, EtcManifestEntry>,
) -> Result<()> {
    for (etc_rel, cfg_rel) in [
        ("loam/runners.json", "runners.json"),
        ("loam/deploy.json", "deploy.json"),
        ("loam/state-contracts.json", "state-contracts.json"),
    ] {
        let rendered = files
            .get(cfg_rel)
            .with_context(|| format!("missing rendered config file '{cfg_rel}'"))?;
        entries.insert(
            etc_rel.to_string(),
            EtcManifestEntry {
                config_rel_path: cfg_rel.to_string(),
                mode: rendered.mode,
                sha256: sha256_hex(&rendered.content),
            },
        );
    }

    let manifest = EtcManifest {
        schema: ETC_MANIFEST_SCHEMA,
        entries,
    };
    manifest
        .validate()
        .context("validating rendered etc-manifest.json")?;
    let content = to_jcs_bytes(&manifest)?;
    insert_unique_file(
        files,
        "etc-manifest.json".into(),
        RenderedFile {
            mode: 0o644,
            content,
        },
    )
}

fn extract_accounts(
    linked: &LinkedHost,
) -> (BTreeMap<String, u32>, BTreeMap<String, RenderedAccountUser>) {
    let mut groups = BTreeMap::new();
    let mut users = BTreeMap::new();
    for res in linked.resources.values() {
        match &res.body {
            ResourceBody::AccountGroup(g) => {
                groups.insert(g.name.clone(), g.gid);
            }
            ResourceBody::AccountUser(u) => {
                users.insert(u.name.clone(), RenderedAccountUser::from(u));
            }
            _ => {}
        }
    }
    (groups, users)
}

#[derive(Debug, Serialize)]
struct RenderedAccountUser {
    uid: u32,
    gid: u32,
    home: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    shell: Option<String>,
    login: bool,
    system: bool,
}

impl From<&AccountUserSpec> for RenderedAccountUser {
    fn from(u: &AccountUserSpec) -> Self {
        Self {
            uid: u.uid,
            gid: u.gid,
            home: u.home.clone(),
            shell: u.shell.clone(),
            login: u.login,
            system: u.system,
        }
    }
}

fn map_etc_to_config_rel(etc_path: &str) -> String {
    if etc_path == boot_inv::BOOT_JSON_ETC_PATH {
        return "boot.json".into();
    }
    let health_prefix = format!("{}/", health::HEALTH_DIR_PREFIX);
    if let Some(fname) = etc_path.strip_prefix(&health_prefix) {
        return format!("health.d/{fname}");
    }
    format!("etc/{}", etc_path.trim_start_matches("/etc/"))
}

pub(crate) fn hash_rendered_tree(files: &BTreeMap<String, RenderedFile>) -> Result<String> {
    let entries: Vec<serde_json::Value> = files
        .iter()
        .map(|(path, f)| {
            serde_json::json!({
                "path": path,
                "mode": f.mode,
                "sha256": sha256_hex(&f.content),
            })
        })
        .collect();
    let canonical = to_jcs_bytes(&entries)?;
    Ok(format!("sha256:{}", sha256_hex(&canonical)))
}
