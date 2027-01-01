//! Shared forward/revert convergence pipeline (`M2_SPEC.md` §6.3 step 4):
//!
//! Used identically by BOTH `internal-activate` (`prev -> cand`) and
//! `internal-revert` (`cand -> prev`):
//! 1. Pre-reload quiesce (`whole_barrier = true`): revert cancels candidate
//!    jobs & stops executing candidate-only work; stops removed activation
//!    sources (deleting persistent timer stamps ONLY when a `Persistent=true`
//!    timer is removed) & removed services while old `ExecStop=` is loaded.
//! 2. Atomic `/run/loam/current` flip (under `switch.lock` ownership check,
//!    never overwriting `RebootEscalation`) + directional `/etc` reconciliation
//!    (`apply_etc_forward` / `apply_etc_reverse` committing `managed-etc.json`).
//! 3. `Manager.Reload()` + Stage B disk-tree (`early`/`normal`/`late`),
//!    override scan, and live D-Bus effective-edge verification for target.
//! 4. Post-reload convergence (`whole_barrier = false` with strict recursive
//!    `held` predicate using persisted `pre_activation_running_jobs`), excluding
//!    `NeverRestartLive` units in BOTH directions, followed by `user_reexec`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use loam_core::durable::{
    monotonic_now_ms, open_confined_dir_under, random_tx_id, read_confined_root_owned_file_under,
};
use loam_core::etc_reconcile::{apply_etc_forward, apply_etc_reverse};
use loam_core::manifests::BootContext;
use loam_core::seed::{SeedManifest, verify_seed};
use loam_core::units_manifest::{
    ManagedRestartPolicy, ManagedUnitEntry, ManagedUnitKind, RenderedGeneratorTree, UnitsManifest,
    render_resolved_units,
};
use loam_core::vendor_units::{VENDOR_UNITS_INDEX_USR_REL, VendorUnitsIndex};
use rustix::fs::{AtFlags, fsync, renameat, symlinkat, unlinkat};

use crate::dbus_systemd::SystemdClient;
use crate::dir_scan::{
    GeneratorVerifyExpected, ScanOptions, scan_systemd_override_dirs, verify_generator_dirs_stage_b,
};
use crate::held::{
    WaitedJob, non_zero_invocation_id_hex, verify_reconciled_unit_outcome, wait_for_jobs,
};
use crate::stage::{
    TrustedAnchor, load_generation_manifests, load_mount_registry,
    verify_registered_mount_provenance,
};
use crate::state::{
    ETC_STATE_DIR, GENERATIONS_DIR, IntendedUnitAction, PreActivationRunningJob, RUN_LOAM_DIR,
    SubmittedJob, TX_DIR, TestFaultConfig, TxPhase, TxState, acquire_switch_lock, load_tx_state,
    save_tx_state, validate_unit_name_for_stamp,
};
use crate::user_reexec::reconcile_live_user_managers;
use crate::verify_systemd::{StageBVerifyContext, verify_systemd_stage_b};

const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const SIGKILL: i32 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConvergeDirection {
    Forward,
    Revert,
}

struct LoadedGeneration {
    seed_sha256: String,
    seed: SeedManifest,
    apps_mount: PathBuf,
    config_mount: PathBuf,
    units: UnitsManifest,
    tree: RenderedGeneratorTree,
}

/// Runs the one shared convergence pipeline (`prev -> cand` on `Forward`,
/// `cand -> prev` on `Revert`) with explicit deadline enforcement.
pub fn run_shared_convergence(
    client: &mut SystemdClient,
    anchor: &TrustedAnchor,
    tx_state: &mut TxState,
    direction: ConvergeDirection,
    deadline_mono_ms: u64,
    faults: &TestFaultConfig,
) -> Result<()> {
    client.subscribe()?;
    let vendor_bytes = read_confined_root_owned_file_under(
        Path::new("/usr"),
        Path::new(VENDOR_UNITS_INDEX_USR_REL),
    )?;
    let vendor_index: VendorUnitsIndex =
        serde_json::from_slice(&vendor_bytes).context("parsing vendor-units-names.json")?;
    vendor_index.validate()?;

    let (from_sha, to_sha, expected_phase) = match direction {
        ConvergeDirection::Forward => (
            tx_state.prev_seed_sha256.clone(),
            tx_state.cand_seed_sha256.clone(),
            TxPhase::Reconciling,
        ),
        ConvergeDirection::Revert => (
            tx_state.cand_seed_sha256.clone(),
            tx_state.prev_seed_sha256.clone(),
            TxPhase::Reverting,
        ),
    };

    let from_gen = load_generation(anchor, &from_sha, &vendor_index)?;
    let to_gen = load_generation(anchor, &to_sha, &vendor_index)?;
    let pre_act = tx_state
        .pre_activation_running_jobs
        .clone()
        .unwrap_or_default();

    // 1. Pre-reload quiesce (`whole_barrier = true`, `S12`, `R3-2`):
    //    - On Forward: capture pre-switch inactivity for existing units gaining
    //      new enablement links so Revert can stop transaction-started timers/
    //      sockets/services when their enablement disappears!
    //    - On Revert: cancel candidate/affected waiting jobs first, then run
    //      source-first pre-reload stop (including transaction-started newly
    //      enabled units whose enablement disappears), and verify zero
    //      candidate-only jobs or activity BEFORE flipping `/run/loam/current`.
    check_deadline(direction, deadline_mono_ms, "pre_reload_quiesce")?;
    if direction == ConvergeDirection::Forward {
        record_newly_enabled_inactive_units(
            client,
            &anchor.live_kboot,
            tx_state,
            &from_gen.units,
            &to_gen.units,
        )?;
    }
    if direction == ConvergeDirection::Revert {
        cancel_candidate_and_affected_waiting_jobs(client, tx_state, &pre_act)?;
    }
    stop_removed_units_pre_reload(
        client,
        &from_gen.units,
        &to_gen.units,
        direction,
        &tx_state.newly_enabled_inactive_units,
        deadline_mono_ms,
    )?;
    if direction == ConvergeDirection::Revert {
        stop_remaining_candidate_only_units(
            client,
            &tx_state.candidate_only_units,
            deadline_mono_ms,
        )?;
        verify_zero_candidate_only_activity(client, &tx_state.candidate_only_units)?;
    }

    // 2. Flip `/run/loam/current` (checked under switch.lock) + `/etc` reconcile.
    check_deadline(direction, deadline_mono_ms, "flip_and_etc")?;
    flip_current_generation_checked(&anchor.live_kboot, &tx_state.tx_id, expected_phase, &to_sha)?;

    let managed_etc = match direction {
        ConvergeDirection::Forward => {
            apply_etc_forward(Path::new("/etc"), Path::new(ETC_STATE_DIR), &tx_state.tx_id)
                .context("forward /etc reconciliation failed")?
        }
        ConvergeDirection::Revert => {
            apply_etc_reverse(Path::new("/etc"), Path::new(ETC_STATE_DIR), &tx_state.tx_id)
                .context("reverse /etc reconciliation failed")?
        }
    };

    // 3. `Manager.Reload()` + Stage B verification for target generation.
    check_deadline(direction, deadline_mono_ms, "reload_and_verify")?;
    client.reload().context("Manager.Reload() failed")?;
    verify_target_stage_b(client, &anchor.boot_ctx, tx_state, &to_gen, &vendor_index)?;

    // 4. Post-reload convergence (`whole_barrier = false` with strict recursive `held`).
    check_deadline(direction, deadline_mono_ms, "post_reload_converge")?;
    converge_post_reload_units(
        client,
        &anchor.live_kboot,
        tx_state,
        &from_gen,
        &to_gen,
        direction,
        &pre_act,
        deadline_mono_ms,
        faults,
    )?;

    if direction == ConvergeDirection::Revert {
        verify_zero_candidate_only_activity(client, &tx_state.candidate_only_units)?;
    }

    // 5. Crash-safe `O_PATH` user_reexec across active `user@<uid>.service` managers.
    //    Pass concrete verified `to_gen.config_mount` (S7) and keep fault hook forward-only (S17).
    run_user_reexec_phase(
        client,
        direction,
        deadline_mono_ms,
        &to_gen.config_mount,
        &managed_etc,
        faults,
    )
}

fn run_user_reexec_phase(
    client: &mut SystemdClient,
    direction: ConvergeDirection,
    deadline_mono_ms: u64,
    config_mount: &Path,
    managed_etc: &loam_core::etc_reconcile::ManagedEtcInventory,
    faults: &TestFaultConfig,
) -> Result<()> {
    check_deadline(direction, deadline_mono_ms, "user_reexec")?;
    let rem_ms = deadline_mono_ms
        .saturating_sub(monotonic_now_ms()?)
        .max(2_000);
    let u_timeout = Duration::from_millis(rem_ms.min(10_000));
    let crash_user_reexec =
        direction == ConvergeDirection::Forward && faults.crash_after_user_reexec_unlink;
    let sync_user_conf_dir = (direction == ConvergeDirection::Forward)
        .then(|| faults.sync_user_conf_scan_dir.as_deref().map(Path::new))
        .flatten();
    let _summary = reconcile_live_user_managers(
        client,
        config_mount,
        managed_etc,
        crash_user_reexec,
        sync_user_conf_dir,
        u_timeout,
    )?;
    Ok(())
}

fn check_deadline(direction: ConvergeDirection, deadline_mono_ms: u64, phase: &str) -> Result<()> {
    let now = monotonic_now_ms()?;
    if now >= deadline_mono_ms {
        bail!(
            "{:?} exceeded absolute monotonic deadline at phase '{phase}' (now={now}ms >= deadline={deadline_mono_ms}ms)",
            direction
        );
    }
    Ok(())
}

fn load_generation(
    anchor: &TrustedAnchor,
    seed_sha256: &str,
    vendor_index: &VendorUnitsIndex,
) -> Result<LoadedGeneration> {
    let gen_dir = Path::new(GENERATIONS_DIR).join(seed_sha256);
    let seed_bytes = read_confined_root_owned_file_under(&gen_dir, Path::new("seed.json"))
        .with_context(|| format!("reading seed.json in {}", gen_dir.display()))?;
    let seed = verify_seed(
        &seed_bytes,
        seed_sha256,
        &anchor.pubkey,
        &anchor.expectation,
        None,
    )
    .map_err(|e| anyhow::anyhow!("verifying generation '{seed_sha256}' seed.json: {e}"))?;
    let registry = load_mount_registry(&anchor.live_kboot)
        .map_err(|e| anyhow::anyhow!("loading verified mount registry: {e}"))?;
    let apps_mount = fs::read_link(gen_dir.join("apps"))
        .with_context(|| format!("readlink {}/apps", gen_dir.display()))?;
    let config_mount = fs::read_link(gen_dir.join("config"))
        .with_context(|| format!("readlink {}/config", gen_dir.display()))?;
    // S6: Re-verify both mount identities against signed digests, /proc/self/mountinfo,
    // mounts.json, and live STATX_MNT_ID_UNIQUE before consuming either generation!
    verify_registered_mount_provenance(
        "apps",
        &seed.products.apps.erofs_verity_digest,
        &apps_mount,
        &registry,
    )
    .map_err(|e| anyhow::anyhow!("verifying generation '{seed_sha256}' apps mount: {e}"))?;
    verify_registered_mount_provenance(
        "config",
        &seed.products.config.erofs_verity_digest,
        &config_mount,
        &registry,
    )
    .map_err(|e| anyhow::anyhow!("verifying generation '{seed_sha256}' config mount: {e}"))?;
    let (units, _etc) = load_generation_manifests(&config_mount)
        .map_err(|e| anyhow::anyhow!("loading manifests from {}: {e}", config_mount.display()))?;
    let apps_prefix = apps_mount.to_string_lossy();
    let tree = render_resolved_units(
        &units,
        &seed.products.apps.entries,
        &apps_mount,
        &apps_prefix,
        vendor_index,
    )?;
    Ok(LoadedGeneration {
        seed_sha256: seed_sha256.to_string(),
        seed,
        apps_mount,
        config_mount,
        units,
        tree,
    })
}

/// On `Revert` (`R3-8`, `S12`): cancels every waiting job whose
/// `id ∈ submitted_jobs` OR whose unit is affected / candidate-only (strictly
/// preserving `pre_activation_running_jobs` with unchanged `InvocationID`).
fn cancel_candidate_and_affected_waiting_jobs(
    client: &mut SystemdClient,
    tx_state: &TxState,
    pre_act: &[PreActivationRunningJob],
) -> Result<()> {
    let pre_map: BTreeMap<u32, &PreActivationRunningJob> =
        pre_act.iter().map(|j| (j.job_id, j)).collect();
    let submitted_ids: BTreeSet<u32> = tx_state.submitted_jobs.iter().map(|j| j.job_id).collect();

    for job in client.list_jobs()? {
        if let Some(pre) = pre_map.get(&job.id)
            && job.state == "running"
            && job.kind == "start"
            && job.unit == pre.unit
            && let Ok(props) = client.get_unit_properties_resilient(&job.unit_path.as_ref())
            && non_zero_invocation_id_hex(&props.invocation_id).as_deref()
                == Some(pre.invocation_id_hex.as_str())
        {
            continue;
        }
        let is_ours = submitted_ids.contains(&job.id)
            || tx_state.affected_units.contains(&job.unit)
            || tx_state.candidate_only_units.contains(&job.unit);
        if is_ours && job.state == "waiting" {
            client.cancel_job(job.id)?;
        }
    }
    Ok(())
}

/// Returns existing non-inert, non-`NeverRestartLive` units present in both
/// generations that gain new `WantedBy`/`RequiredBy` enablement links (`R3-2`).
pub(crate) fn compute_newly_enabled_existing_units(
    from_units: &UnitsManifest,
    to_units: &UnitsManifest,
) -> BTreeSet<String> {
    let from_map: BTreeMap<&str, &ManagedUnitEntry> = from_units
        .units
        .iter()
        .filter(|u| !u.inert)
        .map(|u| (u.name.as_str(), u))
        .collect();
    let mut out = BTreeSet::new();
    for u in &to_units.units {
        if u.inert || u.restart_policy == ManagedRestartPolicy::NeverRestartLive {
            continue;
        }
        let Some(prev_u) = from_map.get(u.name.as_str()).copied() else {
            continue;
        };
        let prev_links: BTreeSet<(&str, &str)> = prev_u
            .wanted_by
            .iter()
            .map(|t| ("wants", t.as_str()))
            .chain(prev_u.required_by.iter().map(|t| ("requires", t.as_str())))
            .collect();
        let next_links: BTreeSet<(&str, &str)> = u
            .wanted_by
            .iter()
            .map(|t| ("wants", t.as_str()))
            .chain(u.required_by.iter().map(|t| ("requires", t.as_str())))
            .collect();
        if !next_links.is_empty() && next_links.iter().any(|l| !prev_links.contains(l)) {
            out.insert(u.name.clone());
        }
    }
    out
}

/// Persists pre-switch inactivity for existing units newly enabled by the
/// candidate (`R3-2`) so rollback quiesces them when their new enablement
/// disappears.
fn record_newly_enabled_inactive_units(
    client: &mut SystemdClient,
    live_kboot: &str,
    tx_state: &mut TxState,
    from_units: &UnitsManifest,
    to_units: &UnitsManifest,
) -> Result<()> {
    let newly_enabled = compute_newly_enabled_existing_units(from_units, to_units);
    if newly_enabled.is_empty() {
        return Ok(());
    }
    let mut inactive = BTreeSet::new();
    for unit in newly_enabled {
        match client.get_unit_if_loaded(&unit)? {
            None => {
                inactive.insert(unit);
            }
            Some(path) => {
                let props = client.get_unit_properties_resilient(&path.as_ref())?;
                if props.active_state == "inactive" || props.active_state == "failed" {
                    inactive.insert(unit);
                }
            }
        }
    }
    if inactive.is_empty() {
        return Ok(());
    }
    persist_tx_field(live_kboot, &tx_state.tx_id, |st| {
        for u in &inactive {
            st.newly_enabled_inactive_units.insert(u.clone());
            st.affected_units.insert(u.clone());
        }
    })?;
    for u in inactive {
        tx_state.newly_enabled_inactive_units.insert(u.clone());
        tx_state.affected_units.insert(u);
    }
    Ok(())
}

/// Selects units from `from_units` to stop pre-reload (`S12`, `R3-2`),
/// returning `(sources, services)` where sources (`.socket`/`.timer`/`.path`)
/// are always stopped before services. On `Revert`, also includes units in
/// `newly_enabled_inactive_units` whose new enablement disappears in `to_units`.
pub(crate) fn select_pre_reload_stop_batches<'a>(
    from_units: &'a UnitsManifest,
    to_units: &UnitsManifest,
    direction: ConvergeDirection,
    newly_enabled_inactive_units: &BTreeSet<String>,
) -> Result<(Vec<&'a ManagedUnitEntry>, Vec<&'a ManagedUnitEntry>)> {
    let to_by_name: BTreeMap<&str, &ManagedUnitEntry> = to_units
        .units
        .iter()
        .filter(|u| !u.inert)
        .map(|u| (u.name.as_str(), u))
        .collect();

    let mut removed_sources: Vec<&'a ManagedUnitEntry> = Vec::new();
    let mut removed_services: Vec<&'a ManagedUnitEntry> = Vec::new();

    for u in &from_units.units {
        if u.inert {
            continue;
        }
        let should_stop = match to_by_name.get(u.name.as_str()).copied() {
            None => true,
            Some(to_u) if direction == ConvergeDirection::Revert => {
                if !newly_enabled_inactive_units.contains(&u.name) {
                    false
                } else {
                    let from_links: BTreeSet<(&str, &str)> = u
                        .wanted_by
                        .iter()
                        .map(|t| ("wants", t.as_str()))
                        .chain(u.required_by.iter().map(|t| ("requires", t.as_str())))
                        .collect();
                    let to_links: BTreeSet<(&str, &str)> = to_u
                        .wanted_by
                        .iter()
                        .map(|t| ("wants", t.as_str()))
                        .chain(to_u.required_by.iter().map(|t| ("requires", t.as_str())))
                        .collect();
                    from_links.iter().any(|l| !to_links.contains(l))
                }
            }
            Some(_) => false,
        };
        if !should_stop {
            continue;
        }
        if u.restart_policy == ManagedRestartPolicy::NeverRestartLive {
            bail!(
                "refusing to stop never-restart-live unit '{}' during live convergence",
                u.name
            );
        }
        match u.kind {
            ManagedUnitKind::Socket | ManagedUnitKind::Timer | ManagedUnitKind::Path => {
                removed_sources.push(u);
            }
            ManagedUnitKind::Service | ManagedUnitKind::Target => {
                removed_services.push(u);
            }
        }
    }
    Ok((removed_sources, removed_services))
}

/// Stops removed activation sources (`.socket`/`.timer`/`.path`) FIRST,
/// deletes stale persistent timer stamps ONLY when a `Persistent=true` timer
/// is removed, then stops removed non-protected services while their old
/// `ExecStop=` definitions are still loaded (`M2_SPEC.md` §6.3 step 4, `S12`, `R3-2`).
fn stop_removed_units_pre_reload(
    client: &mut SystemdClient,
    from_units: &UnitsManifest,
    to_units: &UnitsManifest,
    direction: ConvergeDirection,
    newly_enabled_inactive_units: &BTreeSet<String>,
    deadline_mono_ms: u64,
) -> Result<()> {
    let to_active: BTreeSet<&str> = to_units
        .units
        .iter()
        .filter(|u| !u.inert)
        .map(|u| u.name.as_str())
        .collect();
    let (removed_sources, removed_services) = select_pre_reload_stop_batches(
        from_units,
        to_units,
        direction,
        newly_enabled_inactive_units,
    )?;

    let kill_fallback = direction == ConvergeDirection::Revert;
    stop_unit_batch_whole(client, &removed_sources, deadline_mono_ms, kill_fallback)?;
    for src in &removed_sources {
        // Delete persistent timer stamp ONLY when the timer itself is removed (not merely disabled).
        if src.kind == ManagedUnitKind::Timer
            && src.timer_persistent
            && !to_active.contains(src.name.as_str())
        {
            validate_unit_name_for_stamp(&src.name)?;
            let stamp = Path::new("/var/lib/systemd/timers").join(format!("stamp-{}", src.name));
            // R2-11: Tolerate ENOENT alone; propagate all other stamp-removal failures.
            match fs::remove_file(&stamp) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(anyhow::Error::new(e).context(format!(
                        "removing stale persistent timer stamp '{}'",
                        stamp.display()
                    )));
                }
            }
        }
    }
    stop_unit_batch_whole(client, &removed_services, deadline_mono_ms, kill_fallback)?;
    Ok(())
}

fn stop_unit_batch_whole(
    client: &mut SystemdClient,
    units: &[&ManagedUnitEntry],
    deadline_mono_ms: u64,
    allow_sigkill_fallback: bool,
) -> Result<()> {
    let mut jobs: BTreeMap<u32, WaitedJob> = BTreeMap::new();
    let mut names = BTreeSet::new();
    for u in units {
        if let Some(path) = client.get_unit_if_loaded(&u.name)? {
            let props = client.get_unit_properties_resilient(&path.as_ref())?;
            if props.active_state != "inactive" && props.active_state != "failed" {
                if let Some(jid) = client.stop_unit(&u.name, "replace")? {
                    jobs.insert(jid, WaitedJob::new(&u.name, "stop"));
                }
                names.insert(u.name.clone());
            }
        }
    }
    if !jobs.is_empty() || !names.is_empty() {
        let stop_deadline = if allow_sigkill_fallback {
            (monotonic_now_ms()? + 10_000).min(deadline_mono_ms)
        } else {
            deadline_mono_ms
        };
        let wait_res = if jobs.is_empty() {
            Ok(())
        } else {
            wait_for_jobs(client, &jobs, true, &[], stop_deadline, false).map(|_| ())
        };
        if wait_res.is_err() && allow_sigkill_fallback {
            for name in &names {
                let _ = client.kill_unit(name, "all", SIGKILL);
            }
            let kill_deadline = (monotonic_now_ms()? + 3_000).min(deadline_mono_ms);
            wait_for_units_inactive(client, &names, kill_deadline)?;
        } else {
            wait_res?;
            wait_for_units_inactive(client, &names, deadline_mono_ms)?;
        }
    }
    for u in units {
        let _ = client.reset_failed_unit(&u.name);
    }
    Ok(())
}

/// Defensive sweep after source-first removal on `Revert` for any remaining
/// executing `candidate_only_units` (including `SIGKILL` fallback) before flip.
fn stop_remaining_candidate_only_units(
    client: &mut SystemdClient,
    cand_only: &BTreeSet<String>,
    deadline_mono_ms: u64,
) -> Result<()> {
    let mut stop_jobs: BTreeMap<u32, WaitedJob> = BTreeMap::new();
    let mut active_names = BTreeSet::new();
    for unit in cand_only {
        if let Some(path) = client.get_unit_if_loaded(unit)? {
            let props = client.get_unit_properties_resilient(&path.as_ref())?;
            if props.active_state != "inactive" && props.active_state != "failed" {
                if let Some(jid) = client.stop_unit(unit, "replace")? {
                    stop_jobs.insert(jid, WaitedJob::new(unit, "stop"));
                }
                active_names.insert(unit.clone());
            }
        }
    }
    if !active_names.is_empty() {
        let stop_deadline = (monotonic_now_ms()? + 6_000).min(deadline_mono_ms);
        if !stop_jobs.is_empty()
            && wait_for_jobs(client, &stop_jobs, true, &[], stop_deadline, false).is_err()
        {
            for u in &active_names {
                let _ = client.kill_unit(u, "all", SIGKILL);
            }
        }
        wait_for_units_inactive(client, &active_names, deadline_mono_ms)?;
    }
    for unit in cand_only {
        let _ = client.reset_failed_unit(unit);
    }
    Ok(())
}

fn wait_for_units_inactive(
    client: &mut SystemdClient,
    units: &BTreeSet<String>,
    deadline_mono_ms: u64,
) -> Result<()> {
    loop {
        let mut remaining = Vec::new();
        for u in units {
            if let Some(path) = client.get_unit_if_loaded(u)? {
                let props = client.get_unit_properties_resilient(&path.as_ref())?;
                if props.active_state != "inactive" && props.active_state != "failed" {
                    remaining.push(format!("{}({})", u, props.active_state));
                }
            }
        }
        if remaining.is_empty() {
            return Ok(());
        }
        if monotonic_now_ms()? >= deadline_mono_ms {
            bail!("units failed to reach inactive/failed before deadline: {remaining:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn flip_current_generation_checked(
    live_kboot: &str,
    tx_id: &str,
    expected_phase: TxPhase,
    target_seed_sha256: &str,
) -> Result<()> {
    let _lock = acquire_switch_lock(LOCK_TIMEOUT)
        .context("acquiring switch.lock for /run/loam/current flip")?;
    let state = load_tx_state(Path::new(TX_DIR), true)?
        .context("missing tx state.json during /run/loam/current flip")?;
    ensure!(
        state.kernel_boot_id == live_kboot && state.tx_id == tx_id && state.state == expected_phase,
        "cannot flip /run/loam/current: tx '{tx_id}' no longer owns phase {:?} (found tx='{}', state={:?})",
        expected_phase,
        state.tx_id,
        state.state
    );

    let run_fd = open_confined_dir_under(Path::new(RUN_LOAM_DIR), Path::new(""), false, 0o755)?;
    let rand = random_tx_id()?;
    let tmp_name = format!(".current.tmp.{}", &rand[..12]);
    let target = format!("{GENERATIONS_DIR}/{target_seed_sha256}");
    symlinkat(target.as_str(), run_fd.as_fd(), tmp_name.as_str())
        .with_context(|| format!("creating temp symlink '{tmp_name}' -> '{target}'"))?;
    if let Err(err) = renameat(run_fd.as_fd(), tmp_name.as_str(), run_fd.as_fd(), "current") {
        let _ = unlinkat(run_fd.as_fd(), tmp_name.as_str(), AtFlags::empty());
        return Err(anyhow::Error::new(err).context("atomically flipping /run/loam/current"));
    }
    fsync(run_fd.as_fd()).context("fsync /run/loam after flipping current")?;
    Ok(())
}

fn verify_target_stage_b(
    client: &mut SystemdClient,
    boot_ctx: &BootContext,
    tx_state: &TxState,
    to_gen: &LoadedGeneration,
    vendor_index: &VendorUnitsIndex,
) -> Result<()> {
    verify_generator_dirs_stage_b(
        Path::new("/"),
        &GeneratorVerifyExpected {
            seed_sha256: &to_gen.seed_sha256,
            config_verity_digest: &to_gen.seed.products.config.erofs_verity_digest,
            apps_verity_digest: &to_gen.seed.products.apps.erofs_verity_digest,
            tree: &to_gen.tree,
            require_root_owned: true,
        },
        vendor_index,
    )
    .context("Stage B generator disk verification failed")?;

    let allowed_transient = tx_state.allowed_transient_units();
    scan_systemd_override_dirs(&ScanOptions {
        fs_root: Path::new("/"),
        boot_selection: boot_ctx.boot_selection,
        boot_critical_masks: &boot_ctx.boot_critical_masks,
        trusted_initrd_probe: boot_ctx.trusted_initrd_probe.as_ref(),
        watchdog_system_conf_sha256: boot_ctx
            .watchdog
            .as_ref()
            .map(|w| w.system_conf_sha256.as_str()),
        trial_deadline_dropin_sha256: boot_ctx.trial_deadline_dropin_sha256.as_deref(),
        allowed_transient_units: &allowed_transient,
        require_root_owned: true,
    })
    .context("Stage B systemd override scan failed")?;

    let apps_prefix = to_gen.apps_mount.to_string_lossy();
    verify_systemd_stage_b(
        client,
        &StageBVerifyContext {
            manifest: &to_gen.units,
            vendor_index,
            apps_entries: &to_gen.seed.products.apps.entries,
            apps_mount_root: &to_gen.apps_mount,
            runtime_apps_prefix: &apps_prefix,
            boot_selection: boot_ctx.boot_selection,
            expect_trial_deadline_dropin: boot_ctx.trial_deadline_dropin_sha256.is_some(),
            boot_critical_masks: &boot_ctx.boot_critical_masks,
            trusted_initrd_probe: boot_ctx.trusted_initrd_probe.as_ref(),
            recovery_instance_tag: &tx_state.tx_id,
        },
    )
    .context("Stage B live PID 1 D-Bus verification failed")
}

/// Computes the exact post-reload unit actions between resolved `from_tree` and
/// `to_tree`, excluding `NeverRestartLive` units in BOTH directions and
/// accounting for enablement-link (`WantedBy`/`RequiredBy`) additions (`R2-7`).
pub fn compute_post_reload_actions(
    from_units: &UnitsManifest,
    from_tree: &RenderedGeneratorTree,
    to_units: &UnitsManifest,
    to_tree: &RenderedGeneratorTree,
) -> Vec<IntendedUnitAction> {
    let from_map: BTreeMap<&str, &ManagedUnitEntry> = from_units
        .units
        .iter()
        .filter(|u| !u.inert)
        .map(|u| (u.name.as_str(), u))
        .collect();

    let mut actions = Vec::new();
    for u in &to_units.units {
        if u.inert || u.restart_policy == ManagedRestartPolicy::NeverRestartLive {
            continue;
        }
        let old_unit = from_map.get(u.name.as_str()).copied();
        let old_text = from_tree.files.get(&u.name);
        let new_text = to_tree.files.get(&u.name);
        let is_enabled = !u.wanted_by.is_empty() || !u.required_by.is_empty();

        match old_unit {
            None => {
                if is_enabled {
                    actions.push(IntendedUnitAction {
                        unit: u.name.clone(),
                        action: "start".to_string(),
                    });
                }
            }
            Some(prev_u) => {
                if old_text != new_text {
                    let act = match u.kind {
                        ManagedUnitKind::Target => "start",
                        _ => "restart",
                    };
                    actions.push(IntendedUnitAction {
                        unit: u.name.clone(),
                        action: act.to_string(),
                    });
                } else {
                    // R2-7: An existing unit gaining WantedBy/RequiredBy has identical
                    // unit file text but newly created target enablement symlinks!
                    let prev_links: BTreeSet<(&str, &str)> = prev_u
                        .wanted_by
                        .iter()
                        .map(|t| ("wants", t.as_str()))
                        .chain(prev_u.required_by.iter().map(|t| ("requires", t.as_str())))
                        .collect();
                    let next_links: BTreeSet<(&str, &str)> = u
                        .wanted_by
                        .iter()
                        .map(|t| ("wants", t.as_str()))
                        .chain(u.required_by.iter().map(|t| ("requires", t.as_str())))
                        .collect();
                    if is_enabled && next_links.iter().any(|l| !prev_links.contains(l)) {
                        actions.push(IntendedUnitAction {
                            unit: u.name.clone(),
                            action: "start".to_string(),
                        });
                    }
                }
            }
        }
    }
    actions
}

/// Pure helper selecting extra revert start candidates (`S13`): restricts
/// fallback recovery strictly to enabled non-`NeverRestartLive` units in `prev`
/// that were actually disrupted by this transaction (`affected_units`), so
/// untouched completed oneshots without `RemainAfterExit` are never rerun.
pub(crate) fn select_disrupted_revert_start_candidates(
    to_units: &UnitsManifest,
    already_planned: &BTreeSet<String>,
    affected_units: &BTreeSet<String>,
) -> Vec<String> {
    to_units
        .units
        .iter()
        .filter(|u| {
            !u.inert
                && u.restart_policy != ManagedRestartPolicy::NeverRestartLive
                && !already_planned.contains(&u.name)
                && affected_units.contains(&u.name)
                && (!u.wanted_by.is_empty() || !u.required_by.is_empty())
        })
        .map(|u| u.name.clone())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn converge_post_reload_units(
    client: &mut SystemdClient,
    live_kboot: &str,
    tx_state: &mut TxState,
    from_gen: &LoadedGeneration,
    to_gen: &LoadedGeneration,
    direction: ConvergeDirection,
    pre_act: &[PreActivationRunningJob],
    deadline_mono_ms: u64,
    faults: &TestFaultConfig,
) -> Result<()> {
    let mut actions =
        compute_post_reload_actions(&from_gen.units, &from_gen.tree, &to_gen.units, &to_gen.tree);

    // S13: On Revert, only recover disrupted units in `tx_state.affected_units`
    // that ended up inactive/failed (never rerunning untouched completed oneshots).
    if direction == ConvergeDirection::Revert {
        let planned: BTreeSet<String> = actions.iter().map(|a| a.unit.clone()).collect();
        for unit in select_disrupted_revert_start_candidates(
            &to_gen.units,
            &planned,
            &tx_state.affected_units,
        ) {
            if let Ok(path) = client.load_unit_resilient(&unit)
                && let Ok(props) = client.get_unit_properties_resilient(&path.as_ref())
                && (props.active_state == "inactive" || props.active_state == "failed")
            {
                actions.push(IntendedUnitAction {
                    unit,
                    action: "start".to_string(),
                });
            }
        }
    }

    if actions.is_empty() {
        return Ok(());
    }

    // Persist `intended_actions` under switch.lock BEFORE submitting any jobs!
    persist_tx_field(live_kboot, &tx_state.tx_id, |st| {
        st.intended_actions = actions.clone();
        for a in &actions {
            st.affected_units.insert(a.unit.clone());
        }
    })?;
    tx_state.intended_actions = actions.clone();
    for a in &actions {
        tx_state.affected_units.insert(a.unit.clone());
    }

    let mut waited_jobs: BTreeMap<u32, WaitedJob> = BTreeMap::new();
    for act in &actions {
        check_deadline(direction, deadline_mono_ms, "submit_unit_job")?;
        // Reset start-limit / failed counters before intentional convergence
        // restarts so rapid switch/revert cycles cannot trip systemd's default
        // 5-in-10s DefaultStartLimitBurst and block recovery.
        let _ = client.reset_failed_unit(&act.unit);
        // S1: Use ONE single pre-submission InvocationID snapshot for BOTH
        // submission disconnect reconciliation AND `WaitedJob` lost-signal checks!
        let (job_opt, before_inv) = match act.action.as_str() {
            "restart" => client.restart_unit(&act.unit, "replace")?,
            _ => client.start_unit(&act.unit, "replace")?,
        };
        // Test-only M2-E5b fault hook: die via SIGKILL immediately AFTER PID 1
        // accepts StartUnit and BEFORE recording `job_id` into state.json!
        if direction == ConvergeDirection::Forward
            && faults
                .kill_activate_after_start_before_record_unit
                .as_deref()
                == Some(act.unit.as_str())
        {
            let jid = job_opt.context(
                "test-fault kill_activate_after_start_before_record_unit expected accepted job_id",
            )?;
            eprintln!(
                "loam-switch: test-fault sigkill after StartUnit({}) job_id={} before state record",
                act.unit, jid
            );
            std::thread::sleep(Duration::from_millis(300));
            crate::state::trigger_self_sigkill();
        }
        let waited = WaitedJob::with_before_invocation(&act.unit, &act.action, before_inv);
        if let Some(job_id) = job_opt {
            let rec = SubmittedJob {
                job_id,
                unit: act.unit.clone(),
                kind: act.action.clone(),
            };
            persist_tx_field(live_kboot, &tx_state.tx_id, |st| {
                st.submitted_jobs.push(rec.clone());
            })?;
            tx_state.submitted_jobs.push(rec);
            waited_jobs.insert(job_id, waited);
            if direction == ConvergeDirection::Forward
                && faults.kill_dbus_broker_during_converge_unit.as_deref()
                    == Some(act.unit.as_str())
            {
                crate::state::spawn_broker_kill_for_test(act.unit.clone(), job_id);
            }
        } else {
            // Reconciled disconnect where PID 1 already completed the unit action:
            // verify the unit ran a new invocation and did not fast-fail (S1/S2).
            verify_reconciled_unit_outcome(client, &waited)?;
        }
    }

    if !waited_jobs.is_empty() {
        let _outcome = wait_for_jobs(client, &waited_jobs, false, pre_act, deadline_mono_ms, true)?;
    }
    Ok(())
}

fn verify_zero_candidate_only_activity(
    client: &mut SystemdClient,
    cand_only: &BTreeSet<String>,
) -> Result<()> {
    if cand_only.is_empty() {
        return Ok(());
    }
    let live_jobs = client.list_jobs()?;
    for j in live_jobs {
        ensure!(
            !cand_only.contains(&j.unit),
            "candidate-only unit '{}' still has live job {} ({}/{}) after revert",
            j.unit,
            j.id,
            j.kind,
            j.state
        );
    }
    for u in cand_only {
        if let Some(path) = client.get_unit_if_loaded(u)? {
            let props = client.get_unit_properties_resilient(&path.as_ref())?;
            ensure!(
                props.active_state == "inactive" || props.active_state == "failed",
                "candidate-only unit '{}' is still '{}' after revert",
                u,
                props.active_state
            );
        }
    }
    Ok(())
}

fn persist_tx_field(live_kboot: &str, tx_id: &str, mut f: impl FnMut(&mut TxState)) -> Result<()> {
    let _lock = acquire_switch_lock(LOCK_TIMEOUT)?;
    let mut st = load_tx_state(Path::new(TX_DIR), true)?
        .context("missing tx state.json while persisting convergence progress")?;
    ensure!(
        st.kernel_boot_id == live_kboot && st.tx_id == tx_id,
        "tx '{tx_id}' superseded while persisting convergence progress"
    );
    f(&mut st);
    save_tx_state(Path::new(TX_DIR), &st)
}

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::units_manifest::{ManagedServiceType, ManagedUnitExec};

    fn svc(name: &str, policy: ManagedRestartPolicy) -> ManagedUnitEntry {
        ManagedUnitEntry {
            name: name.into(),
            kind: ManagedUnitKind::Service,
            description: "d".into(),
            service_type: Some(ManagedServiceType::Simple),
            restart_policy: policy,
            inert: false,
            exec: Some(ManagedUnitExec::Static {
                binary: "/usr/bin/true".into(),
                args: Vec::new(),
            }),
            exec_stop: None,
            user: None,
            runtime_directory: None,
            environment: BTreeMap::new(),
            timeout_stop_secs: Some(15),
            timeout_abort_secs: Some(5),
            timeout_start_secs: None,
            remain_after_exit: false,
            wanted_by: vec!["multi-user.target".into()],
            required_by: Vec::new(),
            after: Vec::new(),
            before: Vec::new(),
            wants: Vec::new(),
            requires: Vec::new(),
            requisite: Vec::new(),
            part_of: Vec::new(),
            binds_to: Vec::new(),
            conflicts: Vec::new(),
            socket_listen_stream: None,
            timer_on_calendar: None,
            timer_on_active_sec: None,
            timer_persistent: false,
            timer_accuracy_sec: None,
            path_exists: None,
            activation_sources: Vec::new(),
            aliases: Vec::new(),
        }
    }

    #[test]
    fn post_reload_diff_restarts_changed_app_and_never_restarts_protected_worker() {
        let from_u = UnitsManifest {
            schema: 1,
            units: vec![
                svc("m1-probe.service", ManagedRestartPolicy::RestartOnChange),
                svc("m2-worker.service", ManagedRestartPolicy::NeverRestartLive),
            ],
            masks: Vec::new(),
        };
        let to_u = UnitsManifest {
            schema: 1,
            units: vec![
                svc("m1-probe.service", ManagedRestartPolicy::RestartOnChange),
                svc("m2-worker.service", ManagedRestartPolicy::NeverRestartLive),
                svc("m2-added.service", ManagedRestartPolicy::RestartOnChange),
            ],
            masks: Vec::new(),
        };
        let from_t = RenderedGeneratorTree {
            files: BTreeMap::from([
                (
                    "m1-probe.service".into(),
                    "ExecStart=/opt/loam/apps/aaa/bin".into(),
                ),
                ("m2-worker.service".into(), "Description=v1".into()),
            ]),
            symlinks: BTreeMap::new(),
        };
        let to_t = RenderedGeneratorTree {
            files: BTreeMap::from([
                (
                    "m1-probe.service".into(),
                    "ExecStart=/opt/loam/apps/bbb/bin".into(),
                ),
                ("m2-worker.service".into(), "Description=v2".into()),
                ("m2-added.service".into(), "ExecStart=/usr/bin/true".into()),
            ]),
            symlinks: BTreeMap::new(),
        };
        let actions = compute_post_reload_actions(&from_u, &from_t, &to_u, &to_t);
        assert_eq!(
            actions,
            vec![
                IntendedUnitAction {
                    unit: "m1-probe.service".into(),
                    action: "restart".into(),
                },
                IntendedUnitAction {
                    unit: "m2-added.service".into(),
                    action: "start".into(),
                },
            ]
        );
    }

    #[test]
    fn existing_unit_gaining_enablement_links_receives_start_action() {
        let mut disabled = svc(
            "newly-enabled.service",
            ManagedRestartPolicy::RestartOnChange,
        );
        disabled.wanted_by.clear();
        let enabled = svc(
            "newly-enabled.service",
            ManagedRestartPolicy::RestartOnChange,
        );
        let from_u = UnitsManifest {
            schema: 1,
            units: vec![disabled],
            masks: Vec::new(),
        };
        let to_u = UnitsManifest {
            schema: 1,
            units: vec![enabled],
            masks: Vec::new(),
        };
        let same_tree = RenderedGeneratorTree {
            files: BTreeMap::from([(
                "newly-enabled.service".into(),
                "ExecStart=/usr/bin/true".into(),
            )]),
            symlinks: BTreeMap::new(),
        };
        assert_eq!(
            compute_post_reload_actions(&from_u, &same_tree, &to_u, &same_tree),
            vec![IntendedUnitAction {
                unit: "newly-enabled.service".into(),
                action: "start".into(),
            }]
        );

        // R3-2: On revert, an existing inactive timer newly enabled by candidate is
        // quiesced source-first when its new enablement disappears in prev!
        let mut prev_timer = svc("periodic.timer", ManagedRestartPolicy::RestartOnChange);
        prev_timer.kind = ManagedUnitKind::Timer;
        prev_timer.wanted_by.clear();
        let mut cand_timer = prev_timer.clone();
        cand_timer.wanted_by = vec!["timers.target".into()];
        let prev_m = UnitsManifest {
            schema: 1,
            units: vec![prev_timer],
            masks: Vec::new(),
        };
        let cand_m = UnitsManifest {
            schema: 1,
            units: vec![cand_timer],
            masks: Vec::new(),
        };
        let newly_enabled = compute_newly_enabled_existing_units(&prev_m, &cand_m);
        assert!(newly_enabled.contains("periodic.timer"));
        let (sources, services) = select_pre_reload_stop_batches(
            &cand_m,
            &prev_m,
            ConvergeDirection::Revert,
            &newly_enabled,
        )
        .unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].name, "periodic.timer");
        assert!(services.is_empty());
    }

    #[test]
    fn revert_recovery_starts_only_disrupted_units_and_skips_untouched_oneshots() {
        let mut oneshot = svc("boot-seed.service", ManagedRestartPolicy::RestartOnChange);
        oneshot.service_type = Some(ManagedServiceType::Oneshot);
        let prev = UnitsManifest {
            schema: 1,
            units: vec![
                oneshot,
                svc("disrupted.service", ManagedRestartPolicy::RestartOnChange),
                svc("worker.service", ManagedRestartPolicy::NeverRestartLive),
            ],
            masks: Vec::new(),
        };
        let planned = BTreeSet::new();
        let affected = BTreeSet::from(["disrupted.service".to_string()]);
        assert_eq!(
            select_disrupted_revert_start_candidates(&prev, &planned, &affected),
            vec!["disrupted.service".to_string()]
        );
    }
}
