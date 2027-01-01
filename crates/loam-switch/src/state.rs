//! Transaction state machine schema, single-origin monotonic deadlines,
//! lock-independent terminal markers (`done/<tx>.json`), `/proc/<pid>/stat`
//! actor liveness, and escalation trace logging (`M2_SPEC.md` §6.3, `R3-1`–`R3-4`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue};
use composefs::repository::Repository;
use loam_core::boot_trial::{
    GC_ROOT_PIN_SCHEMA, GcRootPin, acquire_shared_switch_lock,
    remove_gc_root_pin as core_remove_gc_root_pin, write_gc_root_pin as core_write_gc_root_pin,
};
use loam_core::durable::{
    BoundedFlock, open_confined_dir_under, read_confined_root_owned_file_under,
    write_atomic_durable_under,
};
use loam_core::jcs::{reject_duplicate_json_keys, to_jcs_bytes};
use loam_core::seed::{SeedManifest, strip_digest_prefix};
use serde::{Deserialize, Serialize};

pub const TX_STATE_SCHEMA: u32 = 1;
pub const DONE_MARKER_SCHEMA: u32 = 1;

pub const RUN_LOAM_DIR: &str = "/run/loam";
pub const TRUST_DIR: &str = "/run/loam/trust";
pub const CURRENT_LINK: &str = "/run/loam/current";
pub const GENERATIONS_DIR: &str = "/run/loam/generations";
pub const GC_ROOTS_DIR: &str = "/run/loam/gc-roots";
pub const ETC_STATE_DIR: &str = "/run/loam/etc-state";
pub const TX_DIR: &str = "/run/loam/tx";
pub const TX_DONE_REL_DIR: &str = "done";
pub const TX_STATE_FILE: &str = "state.json";
pub const STAGE_LOCK_FILE: &str = "stage.lock";
pub const MOUNTS_REGISTRY_FILE: &str = "mounts.json";
pub const BOOT_VERIFY_RESULT_FILE: &str = "boot-verify-result.json";
pub const USER_REEXEC_DIR: &str = "/run/loam/user-reexec";

pub const MIN_WINDOW_SECS: u64 = 20;
pub const MAX_WINDOW_SECS: u64 = 3600;
pub const DEFAULT_WINDOW_SECS: u64 = 600;
pub const PRE_PUB_TAKEOVER_BOUND_MS: u64 = 15_000;

/// Transaction lifecycle phases (`M2_SPEC.md` §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TxPhase {
    Preparing,
    Arming,
    Retiring,
    Armed,
    Published,
    Reconciling,
    PendingConfirmation,
    Fencing,
    Reverting,
    RebootEscalation,
    Confirmed,
    PreviousConfirmed,
    AbortedPrePublish,
}

impl TxPhase {
    /// Active exclusion set: blocks admission of any new transaction on the
    /// same `kernel_boot_id` (`M2_SPEC.md` §6.3).
    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::Preparing
                | Self::Arming
                | Self::Retiring
                | Self::Armed
                | Self::Published
                | Self::Reconciling
                | Self::PendingConfirmation
                | Self::Fencing
                | Self::Reverting
                | Self::RebootEscalation
        )
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Confirmed | Self::PreviousConfirmed | Self::AbortedPrePublish
        )
    }

    pub fn is_pre_publication(self) -> bool {
        matches!(self, Self::Preparing | Self::Arming | Self::Retiring)
    }
}

/// Snapshot of a pre-existing running `start` job captured by `held::begin`
/// and persisted in `state.json` before forward activation so revert reuses it
/// directly (`M2_SPEC.md` §6.3–§6.4, `R3-8`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreActivationRunningJob {
    pub job_id: u32,
    pub unit: String,
    pub kind: String,
    pub invocation_id_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntendedUnitAction {
    pub unit: String,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubmittedJob {
    pub job_id: u32,
    pub unit: String,
    pub kind: String,
}

/// Durable single-origin monotonic deadlines (`M2_SPEC.md` §6.3, `R3-4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TxDeadlines {
    pub window_secs: u64,
    pub activation_budget_secs: u64,
    pub revert_budget_secs: u64,
    pub t0_mono_ms: u64,
    pub activation_deadline_mono_ms: u64,
    pub revert_deadline_mono_ms: u64,
    pub escalation_deadline_mono_ms: u64,
}

impl TxDeadlines {
    /// Computes consistent deadlines from a single monotonic origin `t0_mono_ms`
    /// (`R3-4`):
    /// - `window_secs ∈ 20..=3600`
    /// - `activation_budget_secs = (window_secs * 3) / 4` (`>= 15s`, leaves `>= 5s` margin)
    /// - `revert_budget_secs = min(60, max(10, window_secs - activation_budget_secs))` (`>= 10s`)
    pub fn compute(window_secs: u64, t0_mono_ms: u64) -> Result<Self> {
        ensure!(
            (MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&window_secs),
            "window {window_secs}s out of supported range {MIN_WINDOW_SECS}..={MAX_WINDOW_SECS}s"
        );
        let activation_budget_secs = (window_secs * 3) / 4;
        let revert_budget_secs = (window_secs - activation_budget_secs).clamp(10, 60);
        let activation_deadline_mono_ms = t0_mono_ms
            .checked_add(activation_budget_secs * 1_000)
            .context("activation deadline overflow")?;
        let revert_deadline_mono_ms = t0_mono_ms
            .checked_add(window_secs * 1_000)
            .context("revert deadline overflow")?;
        let escalation_deadline_mono_ms = t0_mono_ms
            .checked_add((window_secs + revert_budget_secs) * 1_000)
            .context("escalation deadline overflow")?;
        Ok(Self {
            window_secs,
            activation_budget_secs,
            revert_budget_secs,
            t0_mono_ms,
            activation_deadline_mono_ms,
            revert_deadline_mono_ms,
            escalation_deadline_mono_ms,
        })
    }

    pub fn fence_timeout_secs(self) -> u64 {
        (self.revert_budget_secs / 3).clamp(3, 10)
    }
}

/// Authoritative active/last transaction record at `/run/loam/tx/state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TxState {
    pub schema: u32,
    pub tx_id: String,
    pub kernel_boot_id: String,
    pub boot_id: String,
    pub state: TxPhase,
    pub authorized_revision: u64,
    pub allow_downgrade: bool,
    pub policy_only: bool,
    pub owner_pid: u32,
    pub owner_start_time_ticks: u64,
    pub owner_started_mono_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirer_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirer_start_time_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retiring_started_mono_ms: Option<u64>,
    pub deadlines: TxDeadlines,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_revert_elapse_usec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_escalation_elapse_usec: Option<u64>,
    pub prev_seed_sha256: String,
    pub cand_seed_sha256: String,
    pub expected_cgroup: String,
    #[serde(default)]
    pub published_reached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_activation_running_jobs: Option<Vec<PreActivationRunningJob>>,
    #[serde(default)]
    pub intended_actions: Vec<IntendedUnitAction>,
    #[serde(default)]
    pub affected_units: BTreeSet<String>,
    #[serde(default)]
    pub candidate_only_units: BTreeSet<String>,
    #[serde(default)]
    pub newly_enabled_inactive_units: BTreeSet<String>,
    #[serde(default)]
    pub submitted_jobs: Vec<SubmittedJob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl TxState {
    /// Transitions to `next` while strictly enforcing that `RebootEscalation`
    /// is never overwritten by any subsequent transition (`R3-1`).
    pub fn transition_to(&mut self, next: TxPhase) -> Result<()> {
        ensure!(
            self.state != TxPhase::RebootEscalation || next == TxPhase::RebootEscalation,
            "cannot overwrite RebootEscalation with {:?}",
            next
        );
        self.state = next;
        Ok(())
    }

    /// Returns whether an abandoned pre-publication transaction
    /// (`Preparing | Arming | Retiring`) is eligible for bounded takeover
    /// (`R3-2`): active actor is dead (checked via `(pid, start_time_ticks)`) OR
    /// exceeded `PRE_PUB_TAKEOVER_BOUND_MS` (15s).
    pub fn is_pre_pub_takeover_eligible(&self, now_mono_ms: u64) -> bool {
        if !self.state.is_pre_publication() {
            return false;
        }
        let (pid, start_ticks, started_ms) = match self.state {
            TxPhase::Preparing | TxPhase::Arming => (
                self.owner_pid,
                self.owner_start_time_ticks,
                self.owner_started_mono_ms,
            ),
            TxPhase::Retiring => match (
                self.retirer_pid,
                self.retirer_start_time_ticks,
                self.retiring_started_mono_ms,
            ) {
                (Some(p), Some(t), Some(m)) => (p, t, m),
                _ => return true,
            },
            _ => return false,
        };
        if now_mono_ms.saturating_sub(started_ms) >= PRE_PUB_TAKEOVER_BOUND_MS {
            return true;
        }
        !is_pid_alive_with_start_ticks(pid, start_ticks)
    }

    /// Transient systemd units owned by this transaction (allowlisted during
    /// Stage B override scanning).
    pub fn allowed_transient_units(&self) -> BTreeSet<String> {
        tx_transient_units(&self.tx_id)
    }
}

pub fn tx_transient_units(tx_id: &str) -> BTreeSet<String> {
    BTreeSet::from([
        format!("loam-revert@{tx_id}.timer"),
        format!("loam-revert-escalate@{tx_id}.timer"),
        format!("loam-switch-activate@{tx_id}.service"),
    ])
}

/// Lock-independent terminal marker at `/run/loam/tx/done/<tx_id>.json` (`R3-1`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DoneMarker {
    pub schema: u32,
    pub tx_id: String,
    pub kernel_boot_id: String,
    pub terminal_state: TxPhase,
}

impl DoneMarker {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == DONE_MARKER_SCHEMA,
            "unsupported done marker schema {}",
            self.schema
        );
        ensure!(
            self.terminal_state.is_terminal(),
            "done marker terminal_state {:?} is not terminal",
            self.terminal_state
        );
        validate_tx_id_token(&self.tx_id)?;
        Ok(())
    }
}

pub fn validate_tx_id_token(tx_id: &str) -> Result<()> {
    ensure!(
        !tx_id.is_empty()
            && tx_id.len() <= 64
            && tx_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "invalid tx_id '{tx_id}'"
    );
    Ok(())
}

pub fn load_tx_state(tx_dir: &Path, require_root_owned: bool) -> Result<Option<TxState>> {
    let path = tx_dir.join(TX_STATE_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let raw = if require_root_owned {
        read_confined_root_owned_file_under(tx_dir, Path::new(TX_STATE_FILE))?
    } else {
        fs::read(&path).with_context(|| format!("reading {}", path.display()))?
    };
    reject_duplicate_json_keys(&raw)?;
    let parsed: TxState = serde_json::from_slice(&raw).context("parsing tx state.json")?;
    ensure!(
        parsed.schema == TX_STATE_SCHEMA,
        "unsupported tx state schema {}",
        parsed.schema
    );
    validate_tx_id_token(&parsed.tx_id)?;
    Ok(Some(parsed))
}

pub fn acquire_switch_lock(timeout: std::time::Duration) -> Result<BoundedFlock> {
    acquire_shared_switch_lock(timeout)
}

pub fn save_tx_state(tx_dir: &Path, state: &TxState) -> Result<()> {
    validate_tx_id_token(&state.tx_id)?;
    if tx_dir == Path::new(TX_DIR) {
        let _ = open_confined_dir_under(Path::new(RUN_LOAM_DIR), Path::new("tx"), true, 0o700)?;
    } else {
        let _ = open_confined_dir_under(tx_dir, Path::new(""), true, 0o700)?;
    }
    let bytes = to_jcs_bytes(state)?;
    write_atomic_durable_under(tx_dir, Path::new(TX_STATE_FILE), &bytes, 0o600)
}

pub fn read_done_marker(
    tx_dir: &Path,
    tx_id: &str,
    require_root_owned: bool,
) -> Result<Option<DoneMarker>> {
    validate_tx_id_token(tx_id)?;
    let rel = PathBuf::from(TX_DONE_REL_DIR).join(format!("{tx_id}.json"));
    let full = tx_dir.join(&rel);
    if !full.exists() {
        return Ok(None);
    }
    let raw = if require_root_owned {
        read_confined_root_owned_file_under(tx_dir, &rel)?
    } else {
        fs::read(&full).with_context(|| format!("reading {}", full.display()))?
    };
    reject_duplicate_json_keys(&raw)?;
    let marker: DoneMarker = serde_json::from_slice(&raw).context("parsing done marker")?;
    marker.validate()?;
    ensure!(
        marker.tx_id == tx_id,
        "done marker tx_id '{}' != filename '{tx_id}'",
        marker.tx_id
    );
    Ok(Some(marker))
}

pub fn write_done_marker(
    tx_dir: &Path,
    tx_id: &str,
    kernel_boot_id: &str,
    terminal_state: TxPhase,
) -> Result<()> {
    let marker = DoneMarker {
        schema: DONE_MARKER_SCHEMA,
        tx_id: tx_id.to_string(),
        kernel_boot_id: kernel_boot_id.to_string(),
        terminal_state,
    };
    marker.validate()?;
    if tx_dir == Path::new(TX_DIR) {
        let _ = open_confined_dir_under(Path::new(RUN_LOAM_DIR), Path::new("tx"), true, 0o700)?;
    }
    let _ = open_confined_dir_under(tx_dir, Path::new(TX_DONE_REL_DIR), true, 0o700)?;
    let rel = PathBuf::from(TX_DONE_REL_DIR).join(format!("{tx_id}.json"));
    let bytes = to_jcs_bytes(&marker)?;
    write_atomic_durable_under(tx_dir, &rel, &bytes, 0o600)
}

/// Reads field 22 (`starttime` in clock ticks since boot) from `/proc/<pid>/stat`
/// safely handling comm names containing spaces or `)`.
pub fn read_pid_start_time_ticks(pid: u32) -> Result<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat"))
        .with_context(|| format!("reading /proc/{pid}/stat"))?;
    parse_proc_stat_start_ticks(&text)
}

pub fn parse_proc_stat_start_ticks(stat_line: &str) -> Result<u64> {
    let rparen = stat_line
        .rfind(')')
        .context("malformed /proc/<pid>/stat missing ')'")?;
    let after = stat_line
        .get(rparen + 2..)
        .context("malformed /proc/<pid>/stat after ')'")?;
    // Field 3 (state) is index 0 in `after`; field 22 (starttime) is index 19.
    let field = after
        .split_whitespace()
        .nth(19)
        .context("missing field 22 (starttime) in /proc/<pid>/stat")?;
    field
        .parse::<u64>()
        .with_context(|| format!("parsing starttime '{field}'"))
}

pub fn is_pid_alive_with_start_ticks(pid: u32, expected_ticks: u64) -> bool {
    read_pid_start_time_ticks(pid).is_ok_and(|ticks| ticks == expected_ticks)
}

/// Appends one bounded durable JSONL trace record for escalation observability
/// (`M2-E4`: `/persist/var/lib/loam/m2-e4-trace.jsonl`).
#[derive(Debug, Clone, Serialize)]
pub struct EscalationTraceEntry<'a> {
    pub event: &'a str,
    pub source: &'a str,
    pub tx_id: &'a str,
    pub kernel_boot_id: &'a str,
    pub mono_ms: u64,
    pub detail: &'a str,
}

pub fn append_escalation_trace(
    persist_root: &Path,
    entry: &EscalationTraceEntry<'_>,
) -> Result<()> {
    let persist = persist_root.to_path_buf();
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res: Result<()> = (|| {
            let dir_fd = open_confined_dir_under(&persist, Path::new("var/lib/loam"), true, 0o755)?;
            let trace_path = persist.join("var/lib/loam/m2-e4-trace.jsonl");
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o644)
                .open(&trace_path)
                .with_context(|| format!("opening {}", trace_path.display()))?;
            file.write_all(&line)?;
            file.sync_all()?;
            rustix::fs::fsync(dir_fd)?;
            Ok(())
        })();
        let _ = tx.send(res);
    });
    match rx.recv_timeout(std::time::Duration::from_secs(1)) {
        Ok(res) => res,
        Err(_) => anyhow::bail!("escalation trace write timed out after 1s"),
    }
}

/// Scoped RAII guard for temporary `/run/loam/gc-roots/tx-<tx_id>.json` pins
/// (`M3_SPEC.md` §7.2, `S16`). Automatically removes the pin on early `?` return
/// unless `.disarm()` is called after durable `state.json` ownership takes over.
///
/// The only constructor requires an already-opened verified `Repository` (under
/// the caller's held `store.lock`) and verifies all three candidate EROFS
/// digests via `repo.open_digest(...)` BEFORE publishing the pin.
pub struct GcRootPinGuard {
    run_loam_root: PathBuf,
    tx_id: String,
    armed: bool,
}

impl GcRootPinGuard {
    pub fn pin_verified_under_store_lock(
        run_loam_root: &Path,
        tx_id: &str,
        seed_sha256: &str,
        seed: &SeedManifest,
        repo: &Repository<Sha256HashValue>,
    ) -> Result<Self> {
        validate_tx_id_token(tx_id)?;
        repo.require_verity()
            .context("composefs repo require_verity failed before GC pin publication")?;
        verify_candidate_digests_and_write_pin(run_loam_root, tx_id, seed_sha256, seed, repo)?;
        Ok(Self {
            run_loam_root: run_loam_root.to_path_buf(),
            tx_id: tx_id.to_string(),
            armed: true,
        })
    }

    pub fn disarm(mut self) {
        self.armed = false;
    }
}

fn verify_candidate_digests_and_write_pin(
    run_loam_root: &Path,
    tx_id: &str,
    seed_sha256: &str,
    seed: &SeedManifest,
    repo: &Repository<Sha256HashValue>,
) -> Result<()> {
    let digests = [
        strip_digest_prefix(&seed.products.base.erofs_verity_digest, "fsverity-sha256:")?
            .to_string(),
        strip_digest_prefix(&seed.products.apps.erofs_verity_digest, "fsverity-sha256:")?
            .to_string(),
        strip_digest_prefix(
            &seed.products.config.erofs_verity_digest,
            "fsverity-sha256:",
        )?
        .to_string(),
    ];
    for (kind, hex) in ["base", "apps", "config"].into_iter().zip(&digests) {
        let expected = Sha256HashValue::from_hex(hex).map_err(|e| {
            anyhow::anyhow!("invalid candidate {kind} fsverity digest '{hex}': {e}")
        })?;
        repo.open_digest(&expected).with_context(|| {
            format!("verifying candidate {kind} image fsverity-sha256:{hex} via open_digest before GC pin")
        })?;
    }
    let pin = GcRootPin {
        schema: GC_ROOT_PIN_SCHEMA,
        id: format!("tx-{tx_id}"),
        seed_sha256: seed_sha256.to_string(),
        erofs_digests: digests,
    };
    core_write_gc_root_pin(run_loam_root, &pin)
}

impl Drop for GcRootPinGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_gc_root_pin(&self.run_loam_root, &self.tx_id);
        }
    }
}

/// Optional test-only fault injection config loaded strictly when
/// `boot_ctx.trusted_initrd_probe.is_some()` AND root-owned `0600` inside
/// `/run/loam/fault-inject.json`. Never honored on production boots!
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TestFaultConfig {
    #[serde(default)]
    pub hang_activate_ignore_sigterm: bool,
    #[serde(default)]
    pub pre_lock_stall_revert_secs: Option<u64>,
    #[serde(default)]
    pub fail_escalate_helper: bool,
    #[serde(default)]
    pub fail_fence_simulate_populated: bool,
    #[serde(default)]
    pub crash_after_user_reexec_unlink: bool,
    #[serde(default)]
    pub kill_activate_after_start_before_record_unit: Option<String>,
    #[serde(default)]
    pub crash_confirm_before_auth_rename: bool,
    #[serde(default)]
    pub crash_confirm_after_auth_rename: bool,
    #[serde(default)]
    pub crash_arming_after_esc_timer: bool,
    #[serde(default)]
    pub crash_arming_after_rev_timer: bool,
    #[serde(default)]
    pub delay_arming_before_armed_secs: Option<u64>,
    #[serde(default)]
    pub crash_retiring_after_drain: bool,
    #[serde(default)]
    pub kill_dbus_broker_during_converge_unit: Option<String>,
    #[serde(default)]
    pub sync_user_conf_scan_dir: Option<String>,
    #[serde(default)]
    pub partial_generator_omit_marker: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArmingFaultStage {
    AfterEscTimer,
    AfterRevTimer,
}

pub(crate) fn trigger_self_sigkill() -> ! {
    let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL);
    std::process::abort()
}

pub(crate) fn apply_arming_fault_hook(has_probe: bool, stage: ArmingFaultStage) {
    let faults = load_test_fault_config(has_probe);
    match stage {
        ArmingFaultStage::AfterEscTimer if faults.crash_arming_after_esc_timer => {
            trigger_self_sigkill();
        }
        ArmingFaultStage::AfterRevTimer => {
            if faults.crash_arming_after_rev_timer {
                trigger_self_sigkill();
            }
            if let Some(secs) = faults.delay_arming_before_armed_secs {
                std::thread::sleep(std::time::Duration::from_secs(secs));
            }
        }
        _ => {}
    }
}

/// Test-only M2-E3d hook (`S11`): spawns a background thread that synchronizes
/// on the exact accepted `(expected_job_id, target_unit)` job via
/// `/run/systemd/private`, verifies `dbus-broker.service` has a live `MainPID`
/// and `InvocationID`, strictly SIGKILLs `dbus-broker.service` FIRST, verifies
/// SIGKILL termination (`code=2 status=9 result=signal`) while the exact
/// accepted job STILL remains outstanding, then stops `dbus.socket` with zero
/// masks and verifies zero broker reactivation.
pub(crate) fn spawn_broker_kill_for_test(target_unit: String, expected_job_id: u32) {
    std::thread::spawn(move || {
        if let Err(err) = kill_dbus_broker_while_job_active(&target_unit, expected_job_id) {
            eprintln!(
                "loam-switch: test-fault broker kill failed for {target_unit}#{expected_job_id}: {err:#}"
            );
        }
    });
}

fn kill_dbus_broker_while_job_active(target_unit: &str, expected_job_id: u32) -> Result<()> {
    let mut p2p =
        crate::dbus_systemd::SystemdClient::connect_private(std::time::Duration::from_secs(3))?;
    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    let mut job_seen = false;
    while std::time::Instant::now() < wait_deadline {
        if let Ok(jobs) = p2p.list_jobs()
            && jobs
                .iter()
                .any(|j| j.id == expected_job_id && j.unit == target_unit)
        {
            job_seen = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    ensure!(
        job_seen,
        "accepted convergence job '{target_unit}#{expected_job_id}' never became active before broker kill"
    );
    std::thread::sleep(std::time::Duration::from_millis(75));

    let broker_path = p2p
        .get_unit_if_loaded("dbus-broker.service")?
        .context("dbus-broker.service not loaded before broker kill")?;
    let broker_inv_before = p2p
        .get_unit_properties_resilient(&broker_path.as_ref())?
        .invocation_id;
    ensure!(
        !broker_inv_before.is_empty() && broker_inv_before.iter().any(|&b| b != 0),
        "dbus-broker.service had empty InvocationID before broker kill"
    );
    let broker_pid = p2p
        .get_service_properties_resilient(&broker_path.as_ref())?
        .main_pid;
    ensure!(
        broker_pid > 0,
        "dbus-broker.service had MainPID=0 before broker kill"
    );
    ensure!(
        p2p.list_jobs()?
            .iter()
            .any(|j| j.id == expected_job_id && j.unit == target_unit),
        "accepted convergence job {target_unit}#{expected_job_id} was no longer active at broker SIGKILL"
    );

    // S11: SIGKILL dbus-broker.service strictly FIRST (without tolerating
    // NoSuchUnit and without stopping dbus.socket first, which via Requires=
    // could initiate orderly SIGTERM shutdown), wait to observe exact SIGKILL
    // termination on the original InvocationID while the accepted job STILL
    // remains outstanding, then stop dbus.socket so no subsequent client can
    // socket-reactivate dbus-broker during revert.
    p2p.kill_unit_strict("dbus-broker.service", "all", 9)
        .context("sending strict SIGKILL to dbus-broker.service")?;
    let (code, status, result) = wait_broker_sigkill_and_stop_socket(
        &mut p2p,
        broker_pid,
        &broker_inv_before,
        target_unit,
        expected_job_id,
    )?;
    eprintln!(
        "loam-switch: test-fault killed dbus-broker pid={broker_pid} code={code} status={status} result={result} while job {target_unit}#{expected_job_id} active"
    );
    Ok(())
}

fn wait_broker_sigkill_and_stop_socket(
    p2p: &mut crate::dbus_systemd::SystemdClient,
    broker_pid: u32,
    broker_inv_before: &[u8],
    target_unit: &str,
    expected_job_id: u32,
) -> Result<(i32, i32, String)> {
    let stop_deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    let mut final_meta = None;
    while std::time::Instant::now() < stop_deadline {
        let Some(p) = p2p.get_unit_if_loaded("dbus-broker.service")? else {
            anyhow::bail!("dbus-broker.service unloaded before SIGKILL status was observed");
        };
        let up = p2p.get_unit_properties_resilient(&p.as_ref())?;
        let sp = p2p.get_service_properties_resilient(&p.as_ref())?;
        if sp.main_pid == 0 && (up.active_state == "failed" || up.active_state == "inactive") {
            final_meta = Some((
                up.active_state,
                up.invocation_id,
                sp.exec_main_code,
                sp.exec_main_status,
                sp.result,
            ));
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let (broker_state, broker_inv_after, code, status, result) = final_meta.with_context(|| {
        format!("dbus-broker.service pid={broker_pid} did not terminate cleanly after SIGKILL")
    })?;
    ensure!(
        broker_inv_after == broker_inv_before,
        "dbus-broker.service reactivated during SIGKILL (InvocationID changed)"
    );
    ensure!(
        code == 2 && status == 9 && result == "signal",
        "expected dbus-broker.service SIGKILL termination (code=2 status=9 result=signal), got state={broker_state} code={code} status={status} result={result}"
    );
    ensure!(
        p2p.list_jobs()?
            .iter()
            .any(|j| j.id == expected_job_id && j.unit == target_unit),
        "accepted convergence job {target_unit}#{expected_job_id} was no longer outstanding when broker SIGKILL termination was observed"
    );
    p2p.stop_unit("dbus.socket", "replace")
        .context("stopping dbus.socket after observing dbus-broker SIGKILL")?;
    let sock_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut sock_inactive = false;
    while std::time::Instant::now() < sock_deadline {
        match p2p.get_unit_if_loaded("dbus.socket")? {
            None => {
                sock_inactive = true;
                break;
            }
            Some(sock_path) => {
                if p2p
                    .get_unit_properties_resilient(&sock_path.as_ref())?
                    .active_state
                    == "inactive"
                {
                    sock_inactive = true;
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    ensure!(
        sock_inactive,
        "dbus.socket did not become inactive after broker kill"
    );
    if let Some(p) = p2p.get_unit_if_loaded("dbus-broker.service")? {
        let up = p2p.get_unit_properties_resilient(&p.as_ref())?;
        ensure!(
            up.invocation_id == broker_inv_before,
            "dbus-broker.service reactivated while stopping dbus.socket"
        );
    }
    Ok((code, status, result))
}

pub fn load_test_fault_config(has_trusted_initrd_probe: bool) -> TestFaultConfig {
    if !has_trusted_initrd_probe {
        return TestFaultConfig::default();
    }
    let rel = Path::new("fault-inject.json");
    let Ok(bytes) = read_confined_root_owned_file_under(Path::new(RUN_LOAM_DIR), rel) else {
        return TestFaultConfig::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn remove_gc_root_pin(run_loam_root: &Path, tx_id: &str) {
    if validate_tx_id_token(tx_id).is_ok() {
        let _ = core_remove_gc_root_pin(run_loam_root, &format!("tx-{tx_id}"));
    }
}

pub fn validate_unit_name_for_stamp(unit: &str) -> Result<()> {
    ensure!(
        !unit.is_empty() && !unit.contains('/') && !unit.contains(".."),
        "invalid timer unit name '{unit}'"
    );
    Ok(())
}

/// Validates that a `window_secs` CLI flag parses into `20..=3600`.
pub fn parse_window_secs(raw: &str) -> Result<u64> {
    let secs: u64 = raw
        .parse()
        .with_context(|| format!("invalid --window '{raw}'"))?;
    ensure!(
        (MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&secs),
        "--window {secs}s must be within {MIN_WINDOW_SECS}..={MAX_WINDOW_SECS}s"
    );
    Ok(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadlines_are_consistent_for_min_default_and_max_windows() {
        assert!(TxDeadlines::compute(19, 1_000).is_err());
        assert!(TxDeadlines::compute(3601, 1_000).is_err());

        let d20 = TxDeadlines::compute(20, 10_000).unwrap();
        assert_eq!(d20.activation_budget_secs, 15);
        assert_eq!(d20.revert_budget_secs, 10);
        assert_eq!(d20.activation_deadline_mono_ms, 25_000);
        assert_eq!(d20.revert_deadline_mono_ms, 30_000);
        assert_eq!(d20.escalation_deadline_mono_ms, 40_000);
        assert!(d20.activation_deadline_mono_ms + 5_000 <= d20.revert_deadline_mono_ms);
        assert!(d20.revert_deadline_mono_ms + 10_000 <= d20.escalation_deadline_mono_ms);

        let d600 = TxDeadlines::compute(600, 1_000).unwrap();
        assert_eq!(d600.activation_budget_secs, 450);
        assert_eq!(d600.revert_budget_secs, 60);
    }

    #[test]
    fn proc_stat_parser_handles_comm_with_spaces_and_parens() {
        let line = "12345 (loam (switch) v1) S 1 12345 12345 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 4 0 987654 1000 50 18446744073709551615";
        assert_eq!(parse_proc_stat_start_ticks(line).unwrap(), 987654);

        let my_pid = std::process::id();
        let my_ticks = read_pid_start_time_ticks(my_pid).unwrap();
        assert!(is_pid_alive_with_start_ticks(my_pid, my_ticks));
        assert!(!is_pid_alive_with_start_ticks(
            my_pid,
            my_ticks.wrapping_add(1)
        ));
    }

    #[test]
    fn reboot_escalation_is_monotonic_and_done_markers_roundtrip() {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-switch-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("tx-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let my_pid = std::process::id();
        let my_ticks = read_pid_start_time_ticks(my_pid).unwrap();
        let mut st = TxState {
            schema: TX_STATE_SCHEMA,
            tx_id: "tx-abc123".into(),
            kernel_boot_id: "11111111-2222-3333-4444-555555555555".into(),
            boot_id: format!("sha256:{}", "a".repeat(64)),
            state: TxPhase::Retiring,
            authorized_revision: 1,
            allow_downgrade: false,
            policy_only: false,
            owner_pid: my_pid,
            owner_start_time_ticks: my_ticks,
            owner_started_mono_ms: 1_000,
            retirer_pid: Some(my_pid),
            retirer_start_time_ticks: Some(my_ticks),
            retiring_started_mono_ms: Some(1_000),
            deadlines: TxDeadlines::compute(20, 1_000).unwrap(),
            observed_revert_elapse_usec: None,
            observed_escalation_elapse_usec: None,
            prev_seed_sha256: "b".repeat(64),
            cand_seed_sha256: "c".repeat(64),
            expected_cgroup: "/system.slice/loam-switch-activate@tx-abc123.service".into(),
            published_reached: false,
            pre_activation_running_jobs: None,
            intended_actions: Vec::new(),
            affected_units: BTreeSet::new(),
            candidate_only_units: BTreeSet::new(),
            newly_enabled_inactive_units: BTreeSet::new(),
            submitted_jobs: Vec::new(),
            last_error: None,
        };
        assert!(!st.is_pre_pub_takeover_eligible(2_000));
        assert!(st.is_pre_pub_takeover_eligible(16_500));

        st.transition_to(TxPhase::RebootEscalation).unwrap();
        assert!(st.transition_to(TxPhase::PreviousConfirmed).is_err());
        assert!(st.transition_to(TxPhase::Confirmed).is_err());

        save_tx_state(&dir, &st).unwrap();
        assert_eq!(load_tx_state(&dir, false).unwrap(), Some(st));

        write_done_marker(
            &dir,
            "tx-abc123",
            "11111111-2222-3333-4444-555555555555",
            TxPhase::Confirmed,
        )
        .unwrap();
        let dm = read_done_marker(&dir, "tx-abc123", false)
            .unwrap()
            .expect("marker");
        assert_eq!(dm.terminal_state, TxPhase::Confirmed);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gc_root_pin_refuses_unverified_or_missing_candidate_images_without_writing_pin() {
        use composefs::fsverity::Algorithm;
        use composefs::repository::RepositoryConfig;
        use loam_core::seed::{
            AppsProduct, BaseProduct, ConfigProduct, EROFS_IMAGE_FORMAT, SeedEvidence,
            SeedProducts, StateProduct, UnsignedSeedManifest, generate_ed25519_keypair, sign_seed,
        };
        use rustix::fs::CWD;
        use std::collections::BTreeMap;

        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-switch-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("gc-pin-verify-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let run_root = dir.join("run");
        let repo_dir = dir.join("repo");
        fs::create_dir_all(&run_root).unwrap();

        let cfg = RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()).set_insecure();
        let (repo, _) = Repository::<Sha256HashValue>::init_path(CWD, &repo_dir, cfg).unwrap();

        let (sk, _) = generate_ed25519_keypair().unwrap();
        let unsigned = UnsignedSeedManifest {
            format: 1,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            policy_epoch: 1,
            products: SeedProducts {
                base: BaseProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{}", "1".repeat(64)),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    abi_id: format!("sha256:{}", "a".repeat(64)),
                    kernel_sha256: format!("sha256:{}", "2".repeat(64)),
                    initrd_sha256: format!("sha256:{}", "3".repeat(64)),
                    microcode_sha256: None,
                    cmdline_policy: None,
                },
                apps: AppsProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{}", "5".repeat(64)),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    requires_base: format!("sha256:{}", "a".repeat(64)),
                    entries: BTreeMap::new(),
                },
                config: ConfigProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{}", "6".repeat(64)),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    boot_critical_digest: format!("sha256:{}", "7".repeat(64)),
                },
                state: StateProduct {
                    digest: format!("sha256:{}", "8".repeat(64)),
                },
            },
            evidence: SeedEvidence {
                host_git_rev: Some("rev1".into()),
                lock_sha256: format!("sha256:{}", "4".repeat(64)),
                built_at: "2026-12-31T00:00:00Z".into(),
            },
        };
        let (seed, _, seed_sha) = sign_seed(unsigned, &sk, "k1").unwrap();

        // 1. Public API rejects unverified repo before writing any pin.
        let Err(verity_err) = GcRootPinGuard::pin_verified_under_store_lock(
            &run_root,
            "txdeadbeef",
            &seed_sha,
            &seed,
            &repo,
        ) else {
            panic!("insecure repo must refuse pin publication");
        };
        assert!(format!("{verity_err:#}").contains("require_verity"));
        assert!(!run_root.join("gc-roots/tx-txdeadbeef.json").exists());

        // 2. Digest verification rejects missing candidate images via open_digest before writing any pin.
        let missing_err = verify_candidate_digests_and_write_pin(
            &run_root,
            "txdeadbeef",
            &seed_sha,
            &seed,
            &repo,
        )
        .expect_err("missing candidate image must fail open_digest before pin write");
        assert!(format!("{missing_err:#}").contains("open_digest"));
        assert!(!run_root.join("gc-roots/tx-txdeadbeef.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
