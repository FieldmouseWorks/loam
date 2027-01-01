//! Single owner of persistent state-contract verification (`I7`), `state.digest`
//! authentication, and observed on-disk schema markers (`CANON.md` §7,
//! `M2_SPEC.md` §2 & §3.3).
//!
//! Shared directly between `loam plan`/`build`, `loam-init`, and `loam-switch`.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{CWD, Dir, Mode, OFlags, openat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::durable::read_confined_file_checked;
use crate::jcs::{reject_duplicate_json_keys, to_jcs_bytes};
use crate::seed::sha256_hex;

pub const STATE_CONTRACTS_FORMAT: u32 = 1;
pub const STATE_SCHEMAS_FORMAT: u32 = 1;
pub const STATE_SCHEMAS_REL_PATH: &str = "var/lib/loam/state-schemas.json";

/// Canonical `state-contracts.json` envelope rendered into every verified
/// `config` product (`render.rs`) and authenticated against
/// `seed.products.state.digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateContractsFile {
    pub format: u32,
    pub contracts: BTreeMap<String, StateContractSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateContractSpec {
    pub path: String,
    pub owner_user: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub reads: BTreeSet<u32>,
    pub may_write: BTreeSet<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateContractViolation {
    pub path: String,
    pub rule: String,
    pub detail: String,
}

/// Canonical on-disk observed schema markers at
/// `/persist/var/lib/loam/state-schemas.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSchemasFile {
    pub format: u32,
    pub schemas: BTreeMap<String, u32>,
}

impl Default for StateSchemasFile {
    fn default() -> Self {
        Self {
            format: STATE_SCHEMAS_FORMAT,
            schemas: BTreeMap::new(),
        }
    }
}

/// Computes the canonical `sha256:<hex>` `products.state.digest` over
/// `accounts.json` and `state-contracts.json` bytes.
pub fn compute_state_digest(accounts_bytes: &[u8], state_contracts_bytes: &[u8]) -> Result<String> {
    let accounts_str =
        std::str::from_utf8(accounts_bytes).context("accounts.json is not valid UTF-8")?;
    let contracts_str = std::str::from_utf8(state_contracts_bytes)
        .context("state-contracts.json is not valid UTF-8")?;

    let state_payload = to_jcs_bytes(&serde_json::json!({
        "accounts": accounts_str,
        "state_contracts": contracts_str,
    }))?;
    Ok(format!("sha256:{}", sha256_hex(&state_payload)))
}

/// Authenticates `accounts.json` and `state-contracts.json` read from a
/// verified `composefs` config mount against the signed `seed.products.state.digest`
/// (`M2_SPEC.md` §3.3, matching `crates/loam/src/render.rs`).
pub fn authenticate_state_contracts(
    accounts_bytes: &[u8],
    state_contracts_bytes: &[u8],
    expected_state_digest: &str,
) -> Result<BTreeMap<String, StateContractSpec>> {
    let actual_digest = compute_state_digest(accounts_bytes, state_contracts_bytes)?;
    ensure!(
        actual_digest == expected_state_digest,
        "authenticated state.digest mismatch: expected '{expected_state_digest}', computed '{actual_digest}'"
    );

    reject_duplicate_json_keys(state_contracts_bytes)
        .context("rejecting duplicate keys in state-contracts.json")?;
    let parsed: StateContractsFile = serde_json::from_slice(state_contracts_bytes)
        .context("parsing authenticated state-contracts.json")?;
    ensure!(
        parsed.format == STATE_CONTRACTS_FORMAT,
        "unsupported state-contracts.json format {}",
        parsed.format
    );
    for (key, spec) in &parsed.contracts {
        ensure!(
            key == &spec.path,
            "state-contracts.json key '{key}' != spec.path '{}'",
            spec.path
        );
    }
    Ok(parsed.contracts)
}

/// Live on-disk schema observation for a persistent state-contract path under
/// `/persist` (`M2_SPEC.md` §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedPathState {
    /// Explicit schema version recorded in `state-schemas.json`.
    Versioned(u32),
    /// Observed on `/persist` as absent or an empty directory (forward-safe).
    ObservedEmpty,
    /// Observed on `/persist` as a non-empty directory without a schema marker.
    UnversionedNonEmpty,
}

/// A retained deployment slot's authenticated state contracts for order-independent
/// boot-time `I7` verification.
#[derive(Debug, Clone)]
pub struct RetainedContractEntry<'a> {
    pub label: String,
    pub contracts: &'a BTreeMap<String, StateContractSpec>,
}

/// Normalizes a declared logical state-contract path to its confined relative
/// path beneath `persist_root`:
/// - `/persist/var/lib/loam` -> `var/lib/loam` (strip leading `/persist/` once)
/// - `/home/dev` -> `home/dev` (preserve home-directory mapping under `/persist`)
pub fn map_state_contract_path_under_persist(logical_path: &str) -> Result<PathBuf> {
    ensure!(
        logical_path.starts_with('/') && !logical_path.starts_with("//"),
        "state contract path '{logical_path}' must start with a single '/'"
    );
    ensure!(
        logical_path != "/persist" && logical_path != "/",
        "state contract path '{logical_path}' cannot target root or /persist directly"
    );
    let stripped = logical_path
        .strip_prefix("/persist/")
        .unwrap_or_else(|| &logical_path[1..]);
    let mut out = PathBuf::new();
    for seg in stripped.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != ".." && !seg.contains('\0'),
            "unsafe segment '{seg}' in state contract path '{logical_path}'"
        );
        out.push(seg);
    }
    ensure!(
        !out.as_os_str().is_empty(),
        "empty relative state contract path for '{logical_path}'"
    );
    Ok(out)
}

/// Detects distinct logical state-contract paths that normalize to the same
/// persistent directory beneath `/persist` (e.g. `/home/dev` vs
/// `/persist/home/dev`, R2-2), or paths that fail normalization.
fn collect_persisted_path_alias_violations<'a>(
    paths: impl IntoIterator<Item = &'a str>,
    violations: &mut Vec<StateContractViolation>,
) {
    let mut canonical_to_logical: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut unique_paths: BTreeSet<&'a str> = BTreeSet::new();
    unique_paths.extend(paths);
    for path in unique_paths {
        match map_state_contract_path_under_persist(path) {
            Err(e) => violations.push(StateContractViolation {
                path: path.to_string(),
                rule: "invalid_state_path".into(),
                detail: format!("{e:#}"),
            }),
            Ok(rel) => {
                if let Some(existing) = canonical_to_logical.get(&rel)
                    && existing != path
                {
                    violations.push(StateContractViolation {
                        path: path.to_string(),
                        rule: "path_alias_conflict".into(),
                        detail: format!(
                            "conflicting state contract paths '{existing}' and '{path}' normalize to the same persistent directory '{}'",
                            rel.display()
                        ),
                    });
                } else {
                    canonical_to_logical.insert(rel, path.to_string());
                }
            }
        }
    }
}

/// Loads `/persist/var/lib/loam/state-schemas.json` (root-owned confined read;
/// absent -> empty map, corrupted/symlink/non-root -> error) and inspects every
/// path in `paths_to_inspect ∪ state-schemas.json` via confined `O_NOFOLLOW`
/// directory descriptors (`M2_SPEC.md` §3.3, S3, S4, R2-2).
pub fn load_observed_state_schemas(
    persist_root: &Path,
    paths_to_inspect: &BTreeSet<String>,
) -> Result<BTreeMap<String, ObservedPathState>> {
    load_observed_state_schemas_checked(persist_root, paths_to_inspect, true)
}

/// Internal variant allowing unit tests to run unprivileged while still
/// enforcing confined `O_NOFOLLOW`, regular-file, and non-writable checks.
pub fn load_observed_state_schemas_checked(
    persist_root: &Path,
    paths_to_inspect: &BTreeSet<String>,
    require_root_owned: bool,
) -> Result<BTreeMap<String, ObservedPathState>> {
    let parsed = match read_confined_file_checked(
        persist_root,
        Path::new(STATE_SCHEMAS_REL_PATH),
        require_root_owned,
        true,
    )? {
        Some(raw) => {
            reject_duplicate_json_keys(&raw).context("duplicate keys in state-schemas.json")?;
            let file: StateSchemasFile =
                serde_json::from_slice(&raw).context("parsing state-schemas.json")?;
            ensure!(
                file.format == STATE_SCHEMAS_FORMAT,
                "unsupported state-schemas.json format {}",
                file.format
            );
            file
        }
        None => StateSchemasFile::default(),
    };

    let persist_fd = openat(
        CWD,
        persist_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening persist root '{}'", persist_root.display()))?;

    let mut all_paths = paths_to_inspect.clone();
    all_paths.extend(parsed.schemas.keys().cloned());

    let mut alias_violations = Vec::new();
    collect_persisted_path_alias_violations(
        all_paths.iter().map(String::as_str),
        &mut alias_violations,
    );
    if let Some(first) = alias_violations.first() {
        bail!("{}: {}", first.rule, first.detail);
    }

    let mut observed = BTreeMap::new();
    for path in &all_paths {
        let rel = map_state_contract_path_under_persist(path)?;
        let is_nonempty = inspect_confined_dir_nonempty(persist_fd.as_fd(), &rel, path)?;
        let state = if let Some(&v) = parsed.schemas.get(path) {
            ObservedPathState::Versioned(v)
        } else if is_nonempty {
            ObservedPathState::UnversionedNonEmpty
        } else {
            ObservedPathState::ObservedEmpty
        };
        observed.insert(path.clone(), state);
    }

    Ok(observed)
}

fn inspect_confined_dir_nonempty(
    persist_fd: std::os::fd::BorrowedFd<'_>,
    rel_dir: &Path,
    logical_path: &str,
) -> Result<bool> {
    let mut cur_owned: Option<std::os::fd::OwnedFd> = None;
    for comp in rel_dir.components() {
        let std::path::Component::Normal(seg_os) = comp else {
            bail!("unsafe path component in '{logical_path}'");
        };
        let parent = cur_owned.as_ref().map_or(persist_fd, AsFd::as_fd);
        match openat(
            parent,
            seg_os,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => cur_owned = Some(fd),
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "validating persisted state directory '{logical_path}' (component '{}')",
                    seg_os.to_string_lossy()
                )));
            }
        }
    }
    let Some(dir_fd) = cur_owned else {
        bail!("empty persisted path for '{logical_path}'");
    };
    let dir = Dir::read_from(&dir_fd)
        .with_context(|| format!("reading persisted state directory '{logical_path}'"))?;
    for entry_res in dir {
        let entry = entry_res
            .with_context(|| format!("iterating persisted state directory '{logical_path}'"))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Enforces `CANON.md` §7 (`I7`) state-contract forward & rollback safety across
/// `previous`, observed `existing_schemas`, any unversioned non-empty persisted
/// paths, and every retained automatic fallback:
/// - Forward safety: `existing_schema ∈ candidate.reads` (when unknown,
///   conservatively covers `previous.reads ∪ previous.may_write`, and rejects
///   unversioned non-empty persisted data absent from `previous`).
/// - Rollback safety: `candidate.may_write ⊆ previous.reads` (and every
///   retained fallback's `reads`).
/// - Ownership / UID / GID stability & non-removal.
pub fn check_state_contract_transition(
    previous: &BTreeMap<String, StateContractSpec>,
    candidate: &BTreeMap<String, StateContractSpec>,
    existing_schemas: &BTreeMap<String, u32>,
    retained_fallbacks: &[&BTreeMap<String, StateContractSpec>],
) -> Vec<StateContractViolation> {
    check_state_contract_transition_with_unversioned(
        previous,
        candidate,
        existing_schemas,
        &BTreeSet::new(),
        retained_fallbacks,
    )
}

/// Extended `I7` checker that additionally rejects unversioned non-empty
/// persistent directories absent from `previous` (and conservatively checks
/// `previous.reads ∪ previous.may_write` when present in `previous`).
pub fn check_state_contract_transition_with_unversioned(
    previous: &BTreeMap<String, StateContractSpec>,
    candidate: &BTreeMap<String, StateContractSpec>,
    existing_schemas: &BTreeMap<String, u32>,
    unversioned_nonempty: &BTreeSet<String>,
    retained_fallbacks: &[&BTreeMap<String, StateContractSpec>],
) -> Vec<StateContractViolation> {
    let mut violations = Vec::new();
    collect_persisted_path_alias_violations(
        previous
            .keys()
            .chain(candidate.keys())
            .chain(existing_schemas.keys())
            .chain(unversioned_nonempty.iter())
            .chain(retained_fallbacks.iter().flat_map(|fb| fb.keys()))
            .map(String::as_str),
        &mut violations,
    );
    for (path, prev) in previous {
        let Some(cand) = candidate.get(path) else {
            violations.push(StateContractViolation {
                path: path.clone(),
                rule: "contract_removed".into(),
                detail: format!(
                    "persistent state contract '{path}' removed in candidate; explicit migration required"
                ),
            });
            continue;
        };
        check_single_state_contract(
            path,
            prev,
            cand,
            existing_schemas.get(path).copied(),
            &mut violations,
        );
    }

    // Forward safety for every existing on-disk schema path not in `previous`.
    for (path, &existing) in existing_schemas {
        if previous.contains_key(path) {
            continue;
        }
        match candidate.get(path) {
            None => violations.push(StateContractViolation {
                path: path.clone(),
                rule: "contract_removed".into(),
                detail: format!(
                    "existing persisted data v{existing} at '{path}' has no state contract in candidate"
                ),
            }),
            Some(cand) if !cand.reads.contains(&existing) => {
                violations.push(StateContractViolation {
                    path: path.clone(),
                    rule: "forward_safety".into(),
                    detail: format!(
                        "existing schema v{existing} at '{path}' is not in candidate.reads {:?}",
                        cand.reads
                    ),
                });
            }
            Some(_) => {}
        }
    }

    // Unversioned non-empty persisted data absent from `previous` cannot be
    // proven forward-safe (M2_SPEC.md §3.3).
    for path in unversioned_nonempty {
        if !previous.contains_key(path) && !existing_schemas.contains_key(path) {
            violations.push(StateContractViolation {
                path: path.clone(),
                rule: "unversioned_existing_data".into(),
                detail: format!(
                    "non-empty persisted directory '{path}' has no schema marker in state-schemas.json and no previous contract"
                ),
            });
        }
    }

    // Enforce rollback & ownership safety against ALL retained fallbacks for EVERY
    // candidate path, including paths absent from `previous` and reintroduced in
    // `candidate`.
    for (path, cand) in candidate {
        for (fb_idx, fb_map) in retained_fallbacks.iter().enumerate() {
            if let Some(fb) = fb_map.get(path) {
                if cand.owner_user != fb.owner_user || cand.uid != fb.uid || cand.gid != fb.gid {
                    violations.push(StateContractViolation {
                        path: path.clone(),
                        rule: "ownership_drift".into(),
                        detail: format!(
                            "state contract '{path}' changed ownership relative to fallback[{fb_idx}] from {} ({}:{}) to {} ({}:{})",
                            fb.owner_user, fb.uid, fb.gid, cand.owner_user, cand.uid, cand.gid
                        ),
                    });
                }
                if !cand.may_write.is_subset(&fb.reads) {
                    violations.push(StateContractViolation {
                        path: path.clone(),
                        rule: "rollback_safety".into(),
                        detail: format!(
                            "candidate.may_write {:?} at '{path}' is not a subset of fallback[{fb_idx}].reads {:?}",
                            cand.may_write, fb.reads
                        ),
                    });
                }
            }
        }
    }

    violations
}

/// Unconditional + order-independent boot-time `I7` verification (`M2_SPEC.md`
/// §3.3, S2, S4):
/// 1. Every booted contract must declare non-empty `reads`.
/// 2. Every observed `Versioned(v)` must be declared by `booted` with `v ∈ reads`.
/// 3. Every `UnversionedNonEmpty` persisted directory must be declared by at
///    least one retained contract (otherwise rejected as `unversioned_existing_data`).
/// 4. Across EVERY retained deployment slot (independently of Seed digest sort
///    order), enforces:
///    - non-removal (`contract_removed`),
///    - ownership stability (`ownership_drift`),
///    - forward safety (`ObservedEmpty` allowed per §3.3; `Versioned(v)` requires
///      `v ∈ booted.reads`; `UnversionedNonEmpty` or unobserved requires
///      `ret.reads ∪ ret.may_write ⊆ booted.reads`),
///    - rollback safety (`booted.may_write ⊆ ret.reads`).
pub fn check_boot_state_contracts(
    booted: &BTreeMap<String, StateContractSpec>,
    observed: &BTreeMap<String, ObservedPathState>,
    retained: &[RetainedContractEntry<'_>],
) -> Vec<StateContractViolation> {
    let mut violations = Vec::new();
    collect_persisted_path_alias_violations(
        booted
            .keys()
            .chain(observed.keys())
            .chain(retained.iter().flat_map(|r| r.contracts.keys()))
            .map(String::as_str),
        &mut violations,
    );
    for (path, spec) in booted {
        if spec.reads.is_empty() {
            violations.push(StateContractViolation {
                path: path.clone(),
                rule: "empty_reads".into(),
                detail: format!("state contract '{path}' declares empty reads set"),
            });
        }
    }
    for (path, obs) in observed {
        match *obs {
            ObservedPathState::Versioned(existing) => match booted.get(path) {
                None => violations.push(StateContractViolation {
                    path: path.clone(),
                    rule: "contract_removed".into(),
                    detail: format!(
                        "observed persisted schema v{existing} at '{path}' is not declared by booted deployment"
                    ),
                }),
                Some(spec) if !spec.reads.contains(&existing) => {
                    violations.push(StateContractViolation {
                        path: path.clone(),
                        rule: "forward_safety".into(),
                        detail: format!(
                            "observed persisted schema v{existing} at '{path}' is not in booted.reads {:?}",
                            spec.reads
                        ),
                    });
                }
                Some(_) => {}
            },
            ObservedPathState::UnversionedNonEmpty => {
                let covered_by_retained = retained.iter().any(|r| r.contracts.contains_key(path));
                if !covered_by_retained {
                    violations.push(StateContractViolation {
                        path: path.clone(),
                        rule: "unversioned_existing_data".into(),
                        detail: format!(
                            "non-empty persisted directory '{path}' has no schema marker in state-schemas.json and is not declared by any retained deployment"
                        ),
                    });
                }
            }
            ObservedPathState::ObservedEmpty => {}
        }
    }

    for entry in retained {
        check_boot_against_retained_entry(booted, observed, entry, &mut violations);
    }

    violations
}

/// Evaluates bidirectional `I7` state-contract admission for a candidate trial
/// boot (`M3_SPEC.md` §6.4, `S10`, `R2-1`, `R2-2`):
/// 1. Candidate as the booted deployment against observed persistent schemas
///    and ALL **current** retained slots (`current_retained`, including any
///    outgoing previous deployment that remains authorized during the trial
///    before promotion evicts it).
/// 2. Every deployment in the post-promotion retained set
///    `R_post = { candidate } ∪ post_promotion_fallbacks` (both the promoted
///    candidate itself and every automatic fallback) as the booted deployment,
///    both under current `observed` state and under worst-case post-candidate
///    writes (`UnversionedNonEmpty` for initially empty writable paths and
///    every `Versioned(v)` for `v ∈ candidate.may_write`), preventing
///    asymmetric contract additions or unversioned writes from stranding
///    either the promoted candidate or any retained fallback after promotion.
pub fn check_bidirectional_trial_contracts(
    candidate: &BTreeMap<String, StateContractSpec>,
    observed: &BTreeMap<String, ObservedPathState>,
    current_retained: &[RetainedContractEntry<'_>],
    post_promotion_fallbacks: &[RetainedContractEntry<'_>],
) -> Vec<StateContractViolation> {
    let mut all = check_boot_state_contracts(candidate, observed, current_retained);

    let mut post_retained = Vec::with_capacity(post_promotion_fallbacks.len() + 1);
    post_retained.push(RetainedContractEntry {
        label: "promoted candidate".to_string(),
        contracts: candidate,
    });
    for fb in post_promotion_fallbacks {
        post_retained.push(RetainedContractEntry {
            label: fb.label.clone(),
            contracts: fb.contracts,
        });
    }

    for target in &post_retained {
        for v in check_boot_state_contracts(target.contracts, observed, &post_retained) {
            push_unique_violation(&mut all, v);
        }
        for (path, cand_spec) in candidate {
            if !cand_spec.may_write.is_empty()
                && matches!(observed.get(path), Some(ObservedPathState::ObservedEmpty))
            {
                // S3 / R2-1: Candidate writes to an initially empty directory may
                // occur before any version marker is written, producing
                // UnversionedNonEmpty on the next boot of either a fallback OR
                // the promoted candidate itself.
                let mut simulated = observed.clone();
                simulated.insert(path.clone(), ObservedPathState::UnversionedNonEmpty);
                for v in check_boot_state_contracts(target.contracts, &simulated, &post_retained) {
                    push_unique_violation(&mut all, v);
                }
            }
            for &ver in &cand_spec.may_write {
                let mut simulated = observed.clone();
                simulated.insert(path.clone(), ObservedPathState::Versioned(ver));
                for v in check_boot_state_contracts(target.contracts, &simulated, &post_retained) {
                    push_unique_violation(&mut all, v);
                }
            }
        }
    }

    all
}

fn push_unique_violation(out: &mut Vec<StateContractViolation>, candidate: StateContractViolation) {
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}

fn check_boot_against_retained_entry(
    booted: &BTreeMap<String, StateContractSpec>,
    observed: &BTreeMap<String, ObservedPathState>,
    entry: &RetainedContractEntry<'_>,
    violations: &mut Vec<StateContractViolation>,
) {
    for (path, ret_spec) in entry.contracts {
        let Some(cand_spec) = booted.get(path) else {
            violations.push(StateContractViolation {
                path: path.clone(),
                rule: "contract_removed".into(),
                detail: format!(
                    "persistent state contract '{path}' from retained {} removed in booted deployment",
                    entry.label
                ),
            });
            continue;
        };
        if cand_spec.owner_user != ret_spec.owner_user
            || cand_spec.uid != ret_spec.uid
            || cand_spec.gid != ret_spec.gid
        {
            violations.push(StateContractViolation {
                path: path.clone(),
                rule: "ownership_drift".into(),
                detail: format!(
                    "state contract '{path}' changed ownership relative to retained {} from {} ({}:{}) to {} ({}:{})",
                    entry.label,
                    ret_spec.owner_user,
                    ret_spec.uid,
                    ret_spec.gid,
                    cand_spec.owner_user,
                    cand_spec.uid,
                    cand_spec.gid
                ),
            });
        }
        match observed.get(path).copied() {
            Some(ObservedPathState::Versioned(existing)) => {
                if !cand_spec.reads.contains(&existing) {
                    violations.push(StateContractViolation {
                        path: path.clone(),
                        rule: "forward_safety".into(),
                        detail: format!(
                            "observed persisted schema v{existing} at '{path}' is not in booted.reads {:?}",
                            cand_spec.reads
                        ),
                    });
                }
            }
            Some(ObservedPathState::ObservedEmpty) => {}
            Some(ObservedPathState::UnversionedNonEmpty) | None => {
                let possible: BTreeSet<u32> =
                    ret_spec.reads.union(&ret_spec.may_write).copied().collect();
                for v in possible {
                    if !cand_spec.reads.contains(&v) {
                        violations.push(StateContractViolation {
                            path: path.clone(),
                            rule: "forward_safety".into(),
                            detail: format!(
                                "possible unversioned schema v{v} from retained {} at '{path}' is not in booted.reads {:?}",
                                entry.label, cand_spec.reads
                            ),
                        });
                    }
                }
            }
        }
        if !cand_spec.may_write.is_subset(&ret_spec.reads) {
            violations.push(StateContractViolation {
                path: path.clone(),
                rule: "rollback_safety".into(),
                detail: format!(
                    "booted.may_write {:?} at '{path}' is not a subset of retained {}.reads {:?}",
                    cand_spec.may_write, entry.label, ret_spec.reads
                ),
            });
        }
    }
}

fn check_single_state_contract(
    path: &str,
    prev: &StateContractSpec,
    cand: &StateContractSpec,
    existing_schema: Option<u32>,
    violations: &mut Vec<StateContractViolation>,
) {
    if cand.owner_user != prev.owner_user || cand.uid != prev.uid || cand.gid != prev.gid {
        violations.push(StateContractViolation {
            path: path.into(),
            rule: "ownership_drift".into(),
            detail: format!(
                "state contract '{path}' changed ownership from {} ({}:{}) to {} ({}:{})",
                prev.owner_user, prev.uid, prev.gid, cand.owner_user, cand.uid, cand.gid
            ),
        });
    }

    if let Some(existing) = existing_schema {
        if !cand.reads.contains(&existing) {
            violations.push(StateContractViolation {
                path: path.into(),
                rule: "forward_safety".into(),
                detail: format!(
                    "existing schema v{existing} at '{path}' is not in candidate.reads {:?}",
                    cand.reads
                ),
            });
        }
    } else {
        let possible_existing: BTreeSet<u32> = prev.reads.union(&prev.may_write).copied().collect();
        for v in possible_existing {
            if !cand.reads.contains(&v) {
                violations.push(StateContractViolation {
                    path: path.into(),
                    rule: "forward_safety".into(),
                    detail: format!(
                        "possible existing schema v{v} (from previous reads/may_write) at '{path}' is not in candidate.reads {:?}",
                        cand.reads
                    ),
                });
            }
        }
    }

    if !cand.may_write.is_subset(&prev.reads) {
        violations.push(StateContractViolation {
            path: path.into(),
            rule: "rollback_safety".into(),
            detail: format!(
                "candidate.may_write {:?} at '{path}' is not a subset of previous.reads {:?}",
                cand.may_write, prev.reads
            ),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(path: &str, uid: u32, reads: &[u32], may_write: &[u32]) -> StateContractSpec {
        StateContractSpec {
            path: path.into(),
            owner_user: "dev".into(),
            uid,
            gid: uid,
            mode: 0o750,
            reads: reads.iter().copied().collect(),
            may_write: may_write.iter().copied().collect(),
        }
    }

    #[test]
    fn authenticates_state_digest_and_rejects_tampering() {
        let accounts = br#"{"groups":{"dev":1001},"users":{}}"#;
        let mut contracts = BTreeMap::new();
        contracts.insert("/home/dev".into(), spec("/home/dev", 1001, &[1], &[1]));
        let contracts_bytes = to_jcs_bytes(&StateContractsFile {
            format: STATE_CONTRACTS_FORMAT,
            contracts: contracts.clone(),
        })
        .unwrap();

        let expected = compute_state_digest(accounts, &contracts_bytes).unwrap();
        let parsed = authenticate_state_contracts(accounts, &contracts_bytes, &expected).unwrap();
        assert_eq!(parsed, contracts);

        let err = authenticate_state_contracts(
            accounts,
            &contracts_bytes,
            &format!("sha256:{}", "0".repeat(64)),
        )
        .unwrap_err();
        assert!(err.to_string().contains("state.digest mismatch"));
    }

    #[test]
    fn boot_forward_two_deployments_empty_vs_nonempty_and_persist_prefix_normalization() {
        // S2: Two retained deployments where ONLY the second retained contract
        // exposes an incompatible unversioned schema (must reject regardless of order).
        let mut d1 = BTreeMap::new();
        d1.insert("/home/dev".into(), spec("/home/dev", 1001, &[1], &[1]));
        let mut d2 = BTreeMap::new();
        d2.insert("/home/dev".into(), spec("/home/dev", 1001, &[1, 2], &[2]));

        let booted = d1.clone();
        let obs_nonempty =
            BTreeMap::from([("/home/dev".into(), ObservedPathState::UnversionedNonEmpty)]);
        let obs_empty = BTreeMap::from([("/home/dev".into(), ObservedPathState::ObservedEmpty)]);

        let ret_d1_then_d2 = [
            RetainedContractEntry {
                label: "d1".into(),
                contracts: &d1,
            },
            RetainedContractEntry {
                label: "d2".into(),
                contracts: &d2,
            },
        ];
        let ret_d2_then_d1 = [
            RetainedContractEntry {
                label: "d2".into(),
                contracts: &d2,
            },
            RetainedContractEntry {
                label: "d1".into(),
                contracts: &d1,
            },
        ];

        for retained in [&ret_d1_then_d2[..], &ret_d2_then_d1[..]] {
            let v_nonempty = check_boot_state_contracts(&booted, &obs_nonempty, retained);
            assert!(
                v_nonempty.iter().any(|v| v.rule == "forward_safety"),
                "non-empty unversioned dir with d2 may_write={{2}} must fail forward safety regardless of retained order: {v_nonempty:?}"
            );

            // S4: When /home/dev is observed absent/empty on live /persist,
            // forward safety succeeds (and rollback may_write={1} ⊆ d2.reads={1,2} succeeds).
            let v_empty = check_boot_state_contracts(&booted, &obs_empty, retained);
            assert!(
                v_empty.is_empty(),
                "observed empty directory must allow safe transition per M2_SPEC.md §3.3: {v_empty:?}"
            );
        }

        // S3: /persist/var/lib/loam normalizes to var/lib/loam (not persist/var/lib/loam),
        // and symlinks fail closed even when a schema marker is present.
        assert_eq!(
            map_state_contract_path_under_persist("/persist/var/lib/loam").unwrap(),
            PathBuf::from("var/lib/loam")
        );
        assert_eq!(
            map_state_contract_path_under_persist("/home/dev").unwrap(),
            PathBuf::from("home/dev")
        );

        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-core-test-tmp")
        };
        std::fs::create_dir_all(&base).unwrap();
        let mut r = [0u8; 6];
        getrandom::fill(&mut r).unwrap();
        let persist = base.join(format!("sc-test-{}-{}", std::process::id(), hex::encode(r)));
        std::fs::create_dir_all(persist.join("var/lib/loam")).unwrap();
        std::fs::write(persist.join("var/lib/loam/marker.txt"), b"x").unwrap();

        let paths = BTreeSet::from(["/persist/var/lib/loam".into(), "/home/dev".into()]);
        let obs = load_observed_state_schemas_checked(&persist, &paths, false).unwrap();
        assert_eq!(
            obs.get("/persist/var/lib/loam"),
            Some(&ObservedPathState::UnversionedNonEmpty)
        );
        assert_eq!(
            obs.get("/home/dev"),
            Some(&ObservedPathState::ObservedEmpty)
        );

        // Symlink on a marker-present path must still fail closed (S3).
        std::fs::create_dir_all(persist.join("home")).unwrap();
        std::os::unix::fs::symlink(persist.join("var/lib/loam"), persist.join("home/dev")).unwrap();
        let schema_bytes = to_jcs_bytes(&StateSchemasFile {
            format: STATE_SCHEMAS_FORMAT,
            schemas: BTreeMap::from([("/home/dev".into(), 1)]),
        })
        .unwrap();
        crate::durable::write_atomic_durable_under(
            &persist,
            Path::new(STATE_SCHEMAS_REL_PATH),
            &schema_bytes,
            0o644,
        )
        .unwrap();
        assert!(
            load_observed_state_schemas_checked(&persist, &paths, false).is_err(),
            "symlinked state path must fail closed even when state-schemas.json has a marker"
        );
        // Repeated leading slashes (e.g. `///persist/home/dev`, `//home/dev`) must be rejected
        // before prefix stripping so they cannot bypass alias checks (R2-2).
        assert!(map_state_contract_path_under_persist("///persist/home/dev").is_err());
        assert!(map_state_contract_path_under_persist("//home/dev").is_err());
        let slash_alias = BTreeSet::from(["/home/dev".into(), "///persist/home/dev".into()]);
        assert!(
            load_observed_state_schemas_checked(&persist, &slash_alias, false).is_err(),
            "repeated-slash alias ///persist/home/dev must fail observed loading"
        );
        let _ = std::fs::remove_dir_all(&persist);
    }

    #[test]
    fn rejects_aliased_state_contract_paths_targeting_same_persist_dir() {
        // R2-2: Conflicting alias paths (/home/dev and /persist/home/dev) targeting
        // the same persistent directory must fail closed in observation, boot, and transition checks.
        let mut d1 = BTreeMap::new();
        d1.insert("/home/dev".into(), spec("/home/dev", 1001, &[1], &[1]));
        let mut aliased_cand = d1.clone();
        aliased_cand.insert(
            "/persist/home/dev".into(),
            spec("/persist/home/dev", 1001, &[1, 2], &[2]),
        );

        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-core-test-tmp")
        };
        std::fs::create_dir_all(&base).unwrap();
        let mut r = [0u8; 6];
        getrandom::fill(&mut r).unwrap();
        let persist = base.join(format!(
            "sc-alias-{}-{}",
            std::process::id(),
            hex::encode(r)
        ));
        std::fs::create_dir_all(&persist).unwrap();

        let alias_paths = BTreeSet::from(["/home/dev".into(), "/persist/home/dev".into()]);
        assert!(
            load_observed_state_schemas_checked(&persist, &alias_paths, false).is_err(),
            "alias pair /home/dev + /persist/home/dev must fail observed loading"
        );
        let obs_alias_empty = BTreeMap::from([
            ("/home/dev".into(), ObservedPathState::ObservedEmpty),
            ("/persist/home/dev".into(), ObservedPathState::ObservedEmpty),
        ]);
        let v_boot_alias = check_boot_state_contracts(
            &aliased_cand,
            &obs_alias_empty,
            &[RetainedContractEntry {
                label: "d1".into(),
                contracts: &d1,
            }],
        );
        assert!(
            v_boot_alias.iter().any(|v| v.rule == "path_alias_conflict"),
            "boot I7 must reject aliased /home/dev + /persist/home/dev even on empty dir: {v_boot_alias:?}"
        );
        let v_trans_alias =
            check_state_contract_transition(&d1, &aliased_cand, &BTreeMap::new(), &[]);
        assert!(
            v_trans_alias
                .iter()
                .any(|v| v.rule == "path_alias_conflict"),
            "transition I7 must reject aliased /home/dev + /persist/home/dev: {v_trans_alias:?}"
        );
        // Repeated leading slashes (e.g. `///persist/home/dev`, `//home/dev`) must be rejected
        // before prefix stripping so they cannot bypass alias checks (R2-2).
        assert!(map_state_contract_path_under_persist("///persist/home/dev").is_err());
        assert!(map_state_contract_path_under_persist("//home/dev").is_err());
        let slash_alias = BTreeSet::from(["/home/dev".into(), "///persist/home/dev".into()]);
        assert!(
            load_observed_state_schemas_checked(&persist, &slash_alias, false).is_err(),
            "repeated-slash alias ///persist/home/dev must fail observed loading"
        );
        let _ = std::fs::remove_dir_all(&persist);
    }

    #[test]
    fn bidirectional_trial_i7_rejects_asymmetric_new_contract_addition() {
        // S10: Candidate adds a brand-new empty persistent contract `/persist/new-svc`
        // absent from the retained fallback. One-directional admission would pass,
        // stranding the fallback after promotion. Bidirectional admission must reject it!
        let mut fallback = BTreeMap::new();
        fallback.insert("/home/dev".into(), spec("/home/dev", 1001, &[1], &[1]));

        let mut cand = fallback.clone();
        cand.insert(
            "/persist/new-svc".into(),
            spec("/persist/new-svc", 2001, &[1], &[1]),
        );

        let observed = BTreeMap::from([
            ("/home/dev".into(), ObservedPathState::Versioned(1)),
            ("/persist/new-svc".into(), ObservedPathState::ObservedEmpty),
        ]);
        let retained = [RetainedContractEntry {
            label: "previous confirmed".into(),
            contracts: &fallback,
        }];

        // One-directional check alone misses the asymmetric stranding hazard:
        assert!(check_boot_state_contracts(&cand, &observed, &retained).is_empty());

        // Bidirectional check rejects it with `contract_removed` on the fallback!
        let bidir = check_bidirectional_trial_contracts(&cand, &observed, &retained, &retained);
        assert!(
            bidir
                .iter()
                .any(|v| v.path == "/persist/new-svc" && v.rule == "contract_removed"),
            "expected contract_removed on fallback for /persist/new-svc, got: {bidir:?}"
        );
    }

    #[test]
    fn bidirectional_trial_i7_rejects_unversioned_write_stranding_fallback_or_candidate() {
        // S3: Initially empty writable path with cand reads={1,2}, may_write={1}
        // and fallback reads={1}, may_write={1}. If candidate writes without a
        // version marker, fallback's boot check sees UnversionedNonEmpty and
        // rejects it because fallback.reads omits v2 from cand.reads.
        let fallback_narrow = BTreeMap::from([(
            "/persist/app".into(),
            spec("/persist/app", 2001, &[1], &[1]),
        )]);
        let cand_wide = BTreeMap::from([(
            "/persist/app".into(),
            spec("/persist/app", 2001, &[1, 2], &[1]),
        )]);
        let observed = BTreeMap::from([("/persist/app".into(), ObservedPathState::ObservedEmpty)]);
        let retained_narrow = [RetainedContractEntry {
            label: "previous confirmed".into(),
            contracts: &fallback_narrow,
        }];

        let bidir = check_bidirectional_trial_contracts(
            &cand_wide,
            &observed,
            &retained_narrow,
            &retained_narrow,
        );
        assert!(
            bidir
                .iter()
                .any(|v| v.path == "/persist/app" && v.rule == "forward_safety"),
            "expected forward_safety rejection on unversioned write stranding fallback, got: {bidir:?}"
        );

        // R2-1: Reversed read-range — cand reads={1}, may_write={1} and
        // fallback reads={1,2}, may_write={1}. After an unversioned write by
        // candidate, the promoted candidate itself would fail its next boot
        // because the retained fallback's reads include v2.
        let fallback_wide = cand_wide;
        let cand_narrow = fallback_narrow;
        let retained_wide = [RetainedContractEntry {
            label: "previous confirmed".into(),
            contracts: &fallback_wide,
        }];
        let bidir_rev = check_bidirectional_trial_contracts(
            &cand_narrow,
            &observed,
            &retained_wide,
            &retained_wide,
        );
        assert!(
            bidir_rev
                .iter()
                .any(|v| v.path == "/persist/app" && v.rule == "forward_safety"),
            "expected forward_safety rejection on unversioned write stranding promoted candidate, got: {bidir_rev:?}"
        );
    }

    #[test]
    fn bidirectional_trial_i7_checks_candidate_against_outgoing_current_retained() {
        // R2-2: Outgoing previous deployment remains authorized during the trial
        // boot before promotion evicts it, so initial admission must check the
        // candidate against ALL current retained slots, not just post-promotion
        // fallbacks.
        let active = BTreeMap::from([("/home/dev".into(), spec("/home/dev", 1001, &[1], &[1]))]);
        let mut outgoing_prev = active.clone();
        outgoing_prev.insert(
            "/persist/legacy".into(),
            spec("/persist/legacy", 2002, &[1], &[1]),
        );
        let cand = active.clone();
        let observed = BTreeMap::from([
            ("/home/dev".into(), ObservedPathState::Versioned(1)),
            ("/persist/legacy".into(), ObservedPathState::ObservedEmpty),
        ]);
        let current_retained = [
            RetainedContractEntry {
                label: "active".into(),
                contracts: &active,
            },
            RetainedContractEntry {
                label: "outgoing previous".into(),
                contracts: &outgoing_prev,
            },
        ];
        let post_promotion_fallbacks = [RetainedContractEntry {
            label: "active".into(),
            contracts: &active,
        }];

        let bidir = check_bidirectional_trial_contracts(
            &cand,
            &observed,
            &current_retained,
            &post_promotion_fallbacks,
        );
        assert!(
            bidir
                .iter()
                .any(|v| v.path == "/persist/legacy" && v.rule == "contract_removed"),
            "expected contract_removed against outgoing current retained deployment, got: {bidir:?}"
        );
    }
}
