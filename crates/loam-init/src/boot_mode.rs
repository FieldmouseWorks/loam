//! Production `loam.boot=<boot_id>` authorization, single-use `pending_trial`
//! consumption, and unconditional boot-time `I7` state-contract enforcement
//! inside `loam-init` (`CANON.md` §3 & §7, `M2_SPEC.md` §3).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::mount::{MountOptions, mount_at};
use composefs::repository::Repository;
use loam_core::boot_auth::{
    AUTHORIZED_LOCK_REL_PATH, AUTHORIZED_REL_PATH, AuthorizedDeployments, RetainedDeploymentSlot,
    SEEDS_REL_DIR, compute_boot_id,
};
use loam_core::durable::{
    BoundedFlock, kernel_boot_id, read_confined_root_owned_file_under, write_atomic_durable_under,
};
use loam_core::manifests::{ActiveWatchdogContext, BootMode, BootSelection};
use loam_core::seed::{
    AuthPolicy, SeedManifest, TrustExpectation, strip_digest_prefix, verify_seed,
};
use loam_core::state_contract::{
    RetainedContractEntry, StateContractSpec, authenticate_state_contracts,
    check_boot_state_contracts, load_observed_state_schemas,
};
use rustix::fs::CWD;

use crate::spike0::verify_mount_line;
use crate::sys;
use crate::tier3::{InitFailure, MountedProducts, load_embedded_trust_anchor};

pub(crate) const PERSIST_DEV: &str = "/dev/vdb";
pub(crate) const PERSIST_MNT: &str = "/mnt/persist";
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct M3BootExtras {
    pub store_rw_repo_path: String,
    pub boot_identity_bytes: Vec<u8>,
    pub trial_consumed_mono_ns: Option<u64>,
    pub trial_deadline_mono_ns: Option<u64>,
    pub watchdog: ActiveWatchdogContext,
    pub watchdog_conf_text: String,
    pub trial_deadline_dropin_text: Option<String>,
    pub trial_deadline_dropin_sha256: Option<String>,
}

pub(crate) struct ResolvedBootAuth {
    pub mode: BootMode,
    pub selection: BootSelection,
    pub boot_id: String,
    pub seed_sha256: String,
    pub seed_bytes: Vec<u8>,
    pub manifest: SeedManifest,
    pub pubkey: [u8; 32],
    pub expectation: TrustExpectation,
    pub consumed_trial_id: Option<String>,
    pub retained_slots: Vec<RetainedDeploymentSlot>,
    pub min_policy_epoch: u64,
    pub persist_mounted: bool,
    pub m3_extras: Option<M3BootExtras>,
}

/// Resolves and authenticates `loam.boot=<boot_id>` from writable `/dev/vdb`
/// (`/mnt/persist/var/lib/loam/deployments/authorized.json`), durably
/// consuming any matching single-use `pending_trial` BEFORE mounting products
/// or calling `switch_root`, verifying Ed25519 signature + independent
/// host/target + `min_policy_epoch` + `compute_boot_id(&seed) == loam_boot`.
pub(crate) fn verify_boot_from_persist(
    loam_boot: &str,
    fallback: Option<&str>,
) -> std::result::Result<ResolvedBootAuth, InitFailure> {
    let (pubkey, expectation) = load_embedded_trust_anchor()?;

    sys::wait_for_device(Path::new(PERSIST_DEV), Duration::from_secs(10))
        .and_then(|()| sys::mount_ext4(PERSIST_DEV, PERSIST_MNT, false))
        .map_err(|e| InitFailure::simple("mount_persist", "mount_error", None, format!("{e:#}")))?;

    verify_boot_from_mounted_persist(
        Path::new(PERSIST_MNT),
        loam_boot,
        fallback,
        pubkey,
        expectation,
    )
}

/// Resolves and authenticates `loam.boot=<boot_id>` from an already-mounted
/// `/persist` root (shared by M2 ext4 `/dev/vdb` and M3 ZFS `rpool/safe/persist`).
pub(crate) fn verify_boot_from_mounted_persist(
    persist_root: &Path,
    loam_boot: &str,
    fallback: Option<&str>,
    pubkey: [u8; 32],
    expectation: TrustExpectation,
) -> std::result::Result<ResolvedBootAuth, InitFailure> {
    let (resolution, retained_slots, min_policy_epoch) =
        load_and_resolve_authorized(persist_root, loam_boot, fallback, &expectation)?;

    let seed_rel = PathBuf::from(SEEDS_REL_DIR).join(format!("{}.json", resolution.seed_sha256));
    let seed_bytes = read_confined_root_owned_file_under(persist_root, &seed_rel).map_err(|e| {
        InitFailure::simple(
            "read_seed",
            "missing_seed_json",
            None,
            format!("reading {}: {e:#}", seed_rel.display()),
        )
    })?;

    let epoch_policy = AuthPolicy {
        format: 1,
        min_policy_epoch,
        authorized_seeds: Some(vec![resolution.seed_sha256.clone()]),
    };
    let manifest = verify_seed(
        &seed_bytes,
        &resolution.seed_sha256,
        &pubkey,
        &expectation,
        Some(&epoch_policy),
    )
    .map_err(|e| InitFailure::simple("verify_seed", e.kind(), None, e.to_string()))?;

    let computed_boot_id = compute_boot_id(&manifest).map_err(|e| {
        InitFailure::simple("verify_boot_id", "boot_id_error", None, format!("{e:#}"))
    })?;
    if computed_boot_id != loam_boot {
        return Err(InitFailure::simple(
            "verify_boot_id",
            "boot_id_mismatch",
            None,
            format!(
                "signed seed boot_id '{computed_boot_id}' != requested loam.boot '{loam_boot}'"
            ),
        ));
    }

    Ok(ResolvedBootAuth {
        mode: BootMode::Boot,
        selection: resolution.selection,
        boot_id: computed_boot_id,
        seed_sha256: resolution.seed_sha256,
        seed_bytes,
        manifest,
        pubkey,
        expectation,
        consumed_trial_id: resolution.consumed_trial_id,
        retained_slots,
        min_policy_epoch,
        persist_mounted: true,
        m3_extras: None,
    })
}

fn load_and_resolve_authorized(
    persist_root: &Path,
    loam_boot: &str,
    fallback: Option<&str>,
    expectation: &TrustExpectation,
) -> std::result::Result<
    (
        loam_core::boot_auth::BootResolution,
        Vec<RetainedDeploymentSlot>,
        u64,
    ),
    InitFailure,
> {
    let _lock = BoundedFlock::acquire_under(
        persist_root,
        Path::new(AUTHORIZED_LOCK_REL_PATH),
        LOCK_TIMEOUT,
    )
    .map_err(|e| InitFailure::simple("lock_authorized", "lock_error", None, format!("{e:#}")))?;

    let auth_raw =
        read_confined_root_owned_file_under(persist_root, Path::new(AUTHORIZED_REL_PATH)).map_err(
            |e| {
                InitFailure::simple(
                    "read_authorized",
                    "invalid_authorized_file",
                    None,
                    format!("reading {AUTHORIZED_REL_PATH}: {e:#}"),
                )
            },
        )?;
    let mut authorized = AuthorizedDeployments::from_verified_bytes(&auth_raw).map_err(|e| {
        InitFailure::simple(
            "parse_authorized",
            "invalid_authorized_json",
            None,
            format!("{e:#}"),
        )
    })?;

    if authorized.host != expectation.host || authorized.target != expectation.target {
        return Err(InitFailure::simple(
            "verify_authorized_binding",
            "binding_mismatch",
            None,
            format!(
                "authorized.json host/target {}/{} != expected {}/{}",
                authorized.host, authorized.target, expectation.host, expectation.target
            ),
        ));
    }

    let retained_slots = authorized.all_retained_slots();
    let min_policy_epoch = authorized.min_policy_epoch;

    let live_kboot = kernel_boot_id().map_err(|e| {
        InitFailure::simple(
            "kernel_boot_id",
            "kernel_boot_id_error",
            None,
            format!("{e:#}"),
        )
    })?;
    let resolution = authorized
        .resolve_boot(loam_boot, fallback, &live_kboot)
        .map_err(|e| {
            InitFailure::simple(
                "resolve_boot_id",
                "boot_id_not_authorized",
                None,
                format!("{e:#}"),
            )
        })?;

    if resolution.mutated_authorized {
        let updated_bytes = authorized.to_canonical_bytes().map_err(|e| {
            InitFailure::simple(
                "consume_pending_trial",
                "authorized_encode_error",
                None,
                format!("{e:#}"),
            )
        })?;
        write_atomic_durable_under(
            persist_root,
            Path::new(AUTHORIZED_REL_PATH),
            &updated_bytes,
            0o644,
        )
        .map_err(|e| {
            InitFailure::simple(
                "consume_pending_trial",
                "authorized_write_error",
                None,
                format!("{e:#}"),
            )
        })?;
    }

    Ok((resolution, retained_slots, min_policy_epoch))
}

/// Enforces unconditional boot-time `I7` state-contract safety BEFORE
/// `switch_root` (`M2_SPEC.md` §3.3, `R2-12`):
/// 1. Authenticates the booted Seed's `accounts.json` + `state-contracts.json`
///    against signed `seed.products.state.digest`.
/// 2. Checks forward safety against `/mnt/persist/var/lib/loam/state-schemas.json`
///    on EVERY production boot (confirmed, fallback, and `pending_trial`).
/// 3. On `pending_trial` (or any boot whose seed differs from retained
///    deployments), authenticates every retained Seed's `config` from verified
///    `composefs` mounts and enforces rollback & ownership safety (`cand.may_write
///    ⊆ retained.reads`).
pub(crate) fn enforce_boot_state_contracts(
    auth: &ResolvedBootAuth,
    mounted: &MountedProducts,
    repo: &Repository<Sha256HashValue>,
) -> std::result::Result<(), InitFailure> {
    if !auth.persist_mounted {
        return Ok(());
    }
    let insecure = Some(mounted.detected_insecure);
    let booted_accounts =
        fs::read(mounted.config_sysroot_path.join("accounts.json")).map_err(|e| {
            InitFailure::from_anyhow(
                "read_config_accounts",
                "read_config_error",
                insecure,
                e.into(),
            )
        })?;
    let booted_contracts_raw = fs::read(mounted.config_sysroot_path.join("state-contracts.json"))
        .map_err(|e| {
        InitFailure::from_anyhow(
            "verify_state_contracts",
            "missing_state_contracts",
            insecure,
            e.into(),
        )
    })?;
    let booted_contracts = authenticate_state_contracts(
        &booted_accounts,
        &booted_contracts_raw,
        &auth.manifest.products.state.digest,
    )
    .map_err(|e| {
        InitFailure::simple(
            "verify_state_contracts",
            "state_digest_mismatch",
            insecure,
            format!("{e:#}"),
        )
    })?;

    let retained_by_seed =
        load_authenticated_retained_contracts(auth, &booted_contracts, mounted, repo)?;

    let mut all_paths: BTreeSet<String> = booted_contracts.keys().cloned().collect();
    for contracts in retained_by_seed.values() {
        all_paths.extend(contracts.keys().cloned());
    }

    let persist_root = Path::new(PERSIST_MNT);
    let observed = load_observed_state_schemas(persist_root, &all_paths).map_err(|e| {
        InitFailure::simple(
            "verify_state_contracts",
            "state_schemas_error",
            insecure,
            format!("{e:#}"),
        )
    })?;

    let retained_entries: Vec<RetainedContractEntry<'_>> = auth
        .retained_slots
        .iter()
        .filter_map(|slot| {
            retained_by_seed
                .get(&slot.seed_sha256)
                .map(|contracts| RetainedContractEntry {
                    label: format!("deployment {} ({})", slot.boot_id, slot.slot),
                    contracts,
                })
        })
        .collect();

    let violations = check_boot_state_contracts(&booted_contracts, &observed, &retained_entries);
    if !violations.is_empty() {
        return Err(InitFailure::simple(
            "verify_state_contracts",
            "state_contract_violation",
            insecure,
            format!("boot I7 violations: {violations:?}"),
        ));
    }

    Ok(())
}

fn load_authenticated_retained_contracts(
    auth: &ResolvedBootAuth,
    booted_contracts: &BTreeMap<String, StateContractSpec>,
    mounted: &MountedProducts,
    repo: &Repository<Sha256HashValue>,
) -> std::result::Result<BTreeMap<String, BTreeMap<String, StateContractSpec>>, InitFailure> {
    let insecure = Some(mounted.detected_insecure);
    let persist_root = Path::new(PERSIST_MNT);
    let mut by_seed = BTreeMap::new();
    let mut idx = 0usize;

    for slot in &auth.retained_slots {
        let ret_sha = &slot.seed_sha256;
        if by_seed.contains_key(ret_sha) {
            continue;
        }
        if ret_sha == &auth.seed_sha256 {
            by_seed.insert(ret_sha.clone(), booted_contracts.clone());
            continue;
        }

        let seed_rel = PathBuf::from(SEEDS_REL_DIR).join(format!("{ret_sha}.json"));
        let raw = read_confined_root_owned_file_under(persist_root, &seed_rel).map_err(|e| {
            InitFailure::simple(
                "verify_state_contracts",
                "missing_retained_seed",
                insecure,
                format!("reading retained seed {}: {e:#}", seed_rel.display()),
            )
        })?;
        let policy = AuthPolicy {
            format: 1,
            min_policy_epoch: auth.min_policy_epoch,
            authorized_seeds: Some(vec![ret_sha.clone()]),
        };
        let ret_seed = verify_seed(
            &raw,
            ret_sha,
            &auth.pubkey,
            &auth.expectation,
            Some(&policy),
        )
        .map_err(|e| {
            InitFailure::simple(
                "verify_state_contracts",
                e.kind(),
                insecure,
                format!("verifying retained seed {ret_sha}: {e}"),
            )
        })?;

        let cfg_hex = strip_digest_prefix(
            &ret_seed.products.config.erofs_verity_digest,
            "fsverity-sha256:",
        )
        .map_err(|e| {
            InitFailure::simple(
                "verify_state_contracts",
                "bad_digest",
                insecure,
                format!("{e:#}"),
            )
        })?;

        let (accounts_bytes, contracts_bytes) = if cfg_hex == mounted.config_hex {
            let a = fs::read(mounted.config_sysroot_path.join("accounts.json")).map_err(|e| {
                InitFailure::from_anyhow(
                    "verify_state_contracts",
                    "read_config_error",
                    insecure,
                    e.into(),
                )
            })?;
            let c = fs::read(mounted.config_sysroot_path.join("state-contracts.json")).map_err(
                |e| {
                    InitFailure::from_anyhow(
                        "verify_state_contracts",
                        "read_config_error",
                        insecure,
                        e.into(),
                    )
                },
            )?;
            (a, c)
        } else {
            idx += 1;
            let tmp_mnt = PathBuf::from(format!("/mnt/view/fb-{idx}"));
            read_config_files_from_temp_mount(repo, cfg_hex, &tmp_mnt, insecure)?
        };

        let contracts = authenticate_state_contracts(
            &accounts_bytes,
            &contracts_bytes,
            &ret_seed.products.state.digest,
        )
        .map_err(|e| {
            InitFailure::simple(
                "verify_state_contracts",
                "state_digest_mismatch",
                insecure,
                format!("retained seed {ret_sha}: {e:#}"),
            )
        })?;
        by_seed.insert(ret_sha.clone(), contracts);
    }

    Ok(by_seed)
}

fn read_config_files_from_temp_mount(
    repo: &Repository<Sha256HashValue>,
    cfg_hex: &str,
    tmp_mnt: &Path,
    insecure: Option<bool>,
) -> std::result::Result<(Vec<u8>, Vec<u8>), InitFailure> {
    fs::create_dir_all(tmp_mnt).map_err(|e| {
        InitFailure::simple(
            "verify_state_contracts",
            "mkdir_error",
            insecure,
            format!("{e}"),
        )
    })?;
    let digest = Sha256HashValue::from_hex(cfg_hex).map_err(|e| {
        InitFailure::simple(
            "verify_state_contracts",
            "bad_digest",
            insecure,
            format!("{e:#}"),
        )
    })?;
    let fd = repo
        .mount_digest(&digest, &MountOptions::default())
        .map_err(|e| {
            InitFailure::from_anyhow("verify_state_contracts", "mount_digest_error", insecure, e)
        })?;
    mount_at(fd, CWD, tmp_mnt).map_err(|e| {
        InitFailure::simple(
            "verify_state_contracts",
            "mount_at_error",
            insecure,
            format!("{e:#}"),
        )
    })?;
    let tmp_str = tmp_mnt.to_string_lossy().to_string();
    let read_res = (|| -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        verify_mount_line(&tmp_str)?;
        let a = fs::read(tmp_mnt.join("accounts.json"))
            .context("reading retained config accounts.json")?;
        let c = fs::read(tmp_mnt.join("state-contracts.json"))
            .context("reading retained config state-contracts.json")?;
        Ok((a, c))
    })();
    let umount_res = sys::unmount_clean(&tmp_str);
    let _ = fs::remove_dir(tmp_mnt);
    let pair = read_res.map_err(|e| {
        InitFailure::from_anyhow("verify_state_contracts", "read_config_error", insecure, e)
    })?;
    umount_res.map_err(|e| {
        InitFailure::simple(
            "verify_state_contracts",
            "unmount_error",
            insecure,
            format!("{e:#}"),
        )
    })?;
    Ok(pair)
}
