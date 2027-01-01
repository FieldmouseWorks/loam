//! Single owner of `units-manifest.json`, §4.2 security/continuity validators,
//! deterministic systemd unit rendering (`loam-generator`), and static trusted
//! base recovery unit definitions (`M2_SPEC.md` §4.1, §4.2, §5.1, §5.2).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::app_ref::{AppEntry, AppRef};
use crate::manifests::is_reserved_recovery_name;
use crate::seed::sha256_hex;
use crate::systemd::{
    parse_systemd_timespan_usec, systemd_quote_env_assignment, systemd_quote_exec_arg,
    validate_systemd_on_calendar, validate_systemd_unit_name,
};
pub use crate::systemd::{
    validate_live_etc_rel_path, validate_strict_runtime_directory,
    validate_strict_runtime_socket_or_path,
};
use crate::vendor_units::VendorUnitsIndex;

pub const UNITS_MANIFEST_SCHEMA: u32 = 1;
pub const GENERATOR_MARKER_SCHEMA: u32 = 1;
pub const GENERATOR_MARKER_FILENAME: &str = ".loam-generator-complete.json";

/// Static trusted `base` dead-man's-switch revert template installed at
/// `/usr/lib/systemd/system/loam-revert@.service` (`M2_SPEC.md` §4.1).
pub const STATIC_REVERT_SERVICE_TEXT: &str = "\
[Unit]
Description=Loam Dead-Man's-Switch Revert (%i)
DefaultDependencies=no
After=local-fs.target
JobTimeoutSec=105s
JobTimeoutAction=reboot-force
FailureAction=reboot-force

[Service]
Type=oneshot
ManagedOOMPreference=omit
TimeoutStartSec=90s
TimeoutStartFailureMode=kill
TimeoutStopSec=10s
TimeoutAbortSec=5s
ExecStart=/usr/bin/loam-switch internal-revert --tx %i
";

/// Static trusted `base` independent reboot-escalation template installed at
/// `/usr/lib/systemd/system/loam-revert-escalate@.service` (`M2_SPEC.md` §4.1).
pub const STATIC_REVERT_ESCALATE_SERVICE_TEXT: &str = "\
[Unit]
Description=Loam Revert Reboot Escalation (%i)
DefaultDependencies=no
JobTimeoutSec=20s
JobTimeoutAction=reboot-force
FailureAction=reboot-force

[Service]
Type=oneshot
ManagedOOMPreference=omit
TimeoutStartSec=15s
TimeoutStartFailureMode=kill
TimeoutStopSec=5s
ExecStart=/usr/bin/loam-switch internal-escalate-reboot --tx %i
";

/// Static trusted `base` boot verification service installed at
/// `/usr/lib/systemd/system/loam-boot-verify.service` and required by
/// `multi-user.target` (`M2_SPEC.md` §4.1, `R3-15`).
pub const STATIC_BOOT_VERIFY_SERVICE_TEXT: &str = "\
[Unit]
Description=Loam Boot Generator & Unit Verification
DefaultDependencies=no
After=local-fs.target systemd-journald.service
Before=multi-user.target

[Service]
Type=oneshot
RemainAfterExit=yes
ManagedOOMPreference=omit
TimeoutStartSec=30s
TimeoutStartFailureMode=kill
ExecStart=/usr/bin/loam-switch internal-verify-boot
";

/// Static trusted `base` boot settlement & reconciliation service installed at
/// `/usr/lib/systemd/system/loam-boot-settle.service` and wanted by
/// `multi-user.target` (`M3_SPEC.md` §6.3).
pub const STATIC_BOOT_SETTLE_SERVICE_TEXT: &str = "\
[Unit]
Description=Loam Boot Settlement & Reconciliation
Requires=loam-boot-verify.service
After=loam-boot-verify.service network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ManagedOOMPreference=omit
TimeoutStartSec=60s
TimeoutStartFailureMode=kill
ExecStart=/usr/bin/loam-boot settle
";

/// Static trusted `base` trial-boot deadline watchdog timer installed at
/// `/usr/lib/systemd/system/loam-trial-watchdog.timer` and wanted by
/// `sysinit.target` (`M3_SPEC.md` §6.3).
pub const STATIC_TRIAL_WATCHDOG_TIMER_TEXT: &str = "\
[Unit]
Description=Loam Trial Boot Settlement Watchdog Timer
DefaultDependencies=no
ConditionPathExists=/run/loam/trust/pending-trial
Before=sysinit.target

[Timer]
OnBootSec=180s
AccuracySec=1s
Unit=loam-boot-settle-timeout.service
";

/// Static trusted `base` trial-boot timeout escalation service installed at
/// `/usr/lib/systemd/system/loam-boot-settle-timeout.service` (`M3_SPEC.md` §6.3).
pub const STATIC_BOOT_SETTLE_TIMEOUT_SERVICE_TEXT: &str = "\
[Unit]
Description=Loam Trial Boot Settlement Timeout Escalation
DefaultDependencies=no
JobTimeoutSec=10s
JobTimeoutAction=reboot-force
FailureAction=reboot-force

[Service]
Type=oneshot
ManagedOOMPreference=omit
OOMScoreAdjust=-1000
TimeoutStartSec=15s
TimeoutStartFailureMode=kill
ExecStart=/usr/bin/loam-boot internal-trial-timeout
";

/// Complete ordered list of all 6 static trusted base units installed under
/// `/usr/lib/systemd/system/` (`M3_SPEC.md` §6.3).
pub const STATIC_TRUSTED_BASE_UNIT_TEXTS: &[(&str, &str)] = &[
    ("loam-revert@.service", STATIC_REVERT_SERVICE_TEXT),
    (
        "loam-revert-escalate@.service",
        STATIC_REVERT_ESCALATE_SERVICE_TEXT,
    ),
    ("loam-boot-verify.service", STATIC_BOOT_VERIFY_SERVICE_TEXT),
    ("loam-boot-settle.service", STATIC_BOOT_SETTLE_SERVICE_TEXT),
    (
        "loam-trial-watchdog.timer",
        STATIC_TRIAL_WATCHDOG_TIMER_TEXT,
    ),
    (
        "loam-boot-settle-timeout.service",
        STATIC_BOOT_SETTLE_TIMEOUT_SERVICE_TEXT,
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedUnitKind {
    Service,
    Socket,
    Timer,
    Path,
    Target,
}

impl ManagedUnitKind {
    pub fn expected_suffix(self) -> &'static str {
        match self {
            Self::Service => ".service",
            Self::Socket => ".socket",
            Self::Timer => ".timer",
            Self::Path => ".path",
            Self::Target => ".target",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedServiceType {
    Simple,
    Oneshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManagedRestartPolicy {
    RestartOnChange,
    NeverRestartLive,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ManagedUnitExec {
    AppRef { app_ref: AppRef, args: Vec<String> },
    Static { binary: String, args: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedUnitEntry {
    pub name: String,
    pub kind: ManagedUnitKind,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_type: Option<ManagedServiceType>,
    pub restart_policy: ManagedRestartPolicy,
    #[serde(default)]
    pub inert: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<ManagedUnitExec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_stop: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_directory: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_stop_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_abort_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_start_secs: Option<u64>,
    #[serde(default)]
    pub remain_after_exit: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wanted_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wants: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requisite: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub part_of: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binds_to: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_listen_stream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timer_on_calendar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timer_on_active_sec: Option<String>,
    #[serde(default)]
    pub timer_persistent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timer_accuracy_sec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_exists: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activation_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

/// Authoritative unit manifest rendered at `<config>/units-manifest.json`
/// (`M2_SPEC.md` §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnitsManifest {
    pub schema: u32,
    pub units: Vec<ManagedUnitEntry>,
    pub masks: Vec<String>,
}

/// Completion marker written LAST by `loam-generator` inside `<normal-dir>`
/// (`M2_SPEC.md` §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratorCompletionMarker {
    pub schema: u32,
    pub generation_dir: String,
    pub seed_sha256: String,
    pub config_verity_digest: String,
    pub apps_verity_digest: String,
    pub files: BTreeMap<String, String>,
    pub symlinks: BTreeMap<String, String>,
}

/// Deterministic rendered generator output tree (`rel_path -> content/target`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedGeneratorTree {
    pub files: BTreeMap<String, String>,
    pub symlinks: BTreeMap<String, String>,
}

impl RenderedGeneratorTree {
    pub fn file_sha256_map(&self) -> BTreeMap<String, String> {
        self.files
            .iter()
            .map(|(k, v)| (k.clone(), sha256_hex(v.as_bytes())))
            .collect()
    }
}

/// Returns the implicit companion `.service` unit activated by a `.socket`,
/// `.timer`, or `.path` unit (`systemd.socket(5)`, `systemd.timer(5)`,
/// `systemd.path(5)`), or `None` for `.service`/`.target` units.
pub fn implicit_companion_service(
    unit_name: &str,
    kind: ManagedUnitKind,
) -> Result<Option<String>> {
    let suffix = match kind {
        ManagedUnitKind::Socket => ".socket",
        ManagedUnitKind::Timer => ".timer",
        ManagedUnitKind::Path => ".path",
        ManagedUnitKind::Service | ManagedUnitKind::Target => return Ok(None),
    };
    let stem = unit_name
        .strip_suffix(suffix)
        .with_context(|| format!("unit '{unit_name}' missing expected suffix '{suffix}'"))?;
    Ok(Some(format!("{stem}.service")))
}

/// Validates an entire [`UnitsManifest`] against all §4.2 defenses:
/// 1. Reserved recovery names & edges (`E_RESERVED_RECOVERY_UNIT`),
/// 2. Vendor unit namespace & `[allowed_vendor_edges]` (`I3`, `R3-11`),
/// 3. Transitive `never-restart-live` propagation (`R3-9`),
/// 4. Strict `RuntimeDirectory=`, `ListenStream=`, `PathExists=`, timeouts,
///    and unit kind/field consistency (`R3-10`).
pub fn validate_units_manifest(manifest: &UnitsManifest, vendor: &VendorUnitsIndex) -> Result<()> {
    ensure!(
        manifest.schema == UNITS_MANIFEST_SCHEMA,
        "unsupported units-manifest.json schema {}",
        manifest.schema
    );
    vendor.validate()?;

    let mut seen_names = BTreeSet::new();
    let mut seen_aliases = BTreeSet::new();

    for unit in &manifest.units {
        validate_single_managed_unit(unit, vendor, &mut seen_names, &mut seen_aliases)?;
    }

    let mut seen_masks = BTreeSet::new();
    for mask in &manifest.masks {
        validate_systemd_unit_name(mask)?;
        ensure!(
            !is_reserved_recovery_name(mask),
            "mask '{mask}' targets reserved recovery unit prefix"
        );
        ensure!(
            vendor.matches_vendor_unit(mask),
            "mask '{mask}' does not name a reviewed vendor unit or template"
        );
        ensure!(
            !seen_names.contains(mask) && !seen_aliases.contains(mask),
            "mask '{mask}' collides with a managed unit or alias"
        );
        ensure!(
            seen_masks.insert(mask.clone()),
            "duplicate mask '{mask}' in units-manifest.json"
        );
    }

    // Layer 3: Transitive never-restart-live propagation check (R3-9, S7).
    let prop_errors = check_never_restart_live_propagation(&manifest.units, vendor);
    ensure!(
        prop_errors.is_empty(),
        "never-restart-live continuity violation: {}",
        prop_errors.join("; ")
    );

    Ok(())
}

fn validate_single_managed_unit(
    unit: &ManagedUnitEntry,
    vendor: &VendorUnitsIndex,
    seen_names: &mut BTreeSet<String>,
    seen_aliases: &mut BTreeSet<String>,
) -> Result<()> {
    validate_systemd_unit_name(&unit.name)?;
    ensure!(
        unit.name.ends_with(unit.kind.expected_suffix()),
        "unit '{}' does not end with expected suffix '{}'",
        unit.name,
        unit.kind.expected_suffix()
    );
    ensure!(
        !is_reserved_recovery_name(&unit.name),
        "managed unit '{}' matches reserved recovery prefix",
        unit.name
    );
    ensure!(
        !vendor.matches_vendor_unit(&unit.name),
        "managed unit '{}' collides with vendor unit namespace (I3)",
        unit.name
    );
    ensure!(
        seen_names.insert(unit.name.clone()),
        "duplicate managed unit '{}'",
        unit.name
    );
    ensure!(
        !unit.description.is_empty() && !unit.description.chars().any(|c| c.is_ascii_control()),
        "unit '{}' description must be non-empty single-line text",
        unit.name
    );

    for alias in &unit.aliases {
        validate_systemd_unit_name(alias)?;
        ensure!(
            !is_reserved_recovery_name(alias),
            "unit '{}' alias '{alias}' matches reserved recovery prefix",
            unit.name
        );
        ensure!(
            !vendor.matches_vendor_unit(alias),
            "unit '{}' alias '{alias}' collides with vendor unit namespace (I3)",
            unit.name
        );
        ensure!(
            alias != &unit.name && seen_aliases.insert(alias.clone()),
            "duplicate or self-referential alias '{alias}' on unit '{}'",
            unit.name
        );
    }

    validate_unit_edges(unit, vendor)?;
    validate_unit_kind_fields(unit)?;
    Ok(())
}

fn validate_unit_edges(unit: &ManagedUnitEntry, vendor: &VendorUnitsIndex) -> Result<()> {
    let activation_edges: &[(&str, &[String])] = &[
        ("WantedBy", &unit.wanted_by),
        ("RequiredBy", &unit.required_by),
        ("Wants", &unit.wants),
        ("Requires", &unit.requires),
        ("Requisite", &unit.requisite),
        ("PartOf", &unit.part_of),
        ("BindsTo", &unit.binds_to),
    ];
    let ordering_or_conflict_edges: &[(&str, &[String])] = &[
        ("After", &unit.after),
        ("Before", &unit.before),
        ("Conflicts", &unit.conflicts),
        ("ActivationSources", &unit.activation_sources),
    ];

    for (directive, list) in activation_edges
        .iter()
        .chain(ordering_or_conflict_edges.iter())
    {
        for target in *list {
            validate_systemd_unit_name(target).with_context(|| {
                format!(
                    "invalid unit name '{target}' in {directive}= of '{}'",
                    unit.name
                )
            })?;
            ensure!(
                !is_reserved_recovery_name(target),
                "unit '{}' {directive}='{target}' references reserved recovery prefix",
                unit.name
            );
        }
    }

    // I3 / R3-11: Every candidate-to-vendor activation/dependency edge must be
    // explicitly allowlisted in vendor-units.lock.toml [allowed_vendor_edges].
    for (directive, list) in activation_edges {
        for target in *list {
            if vendor.matches_vendor_unit(target) {
                ensure!(
                    vendor.allows_vendor_edge(target),
                    "unit '{}' {directive}='{target}' introduces unreviewed vendor enablement/dependency edge (I3)",
                    unit.name
                );
            }
        }
    }

    // S5: Implicit companion service activation for .socket/.timer/.path units
    // must obey both reserved-recovery protection and the reviewed vendor edge allowlist.
    if let Some(companion) = implicit_companion_service(&unit.name, unit.kind)? {
        ensure!(
            !is_reserved_recovery_name(&companion),
            "unit '{}' implicitly activates reserved recovery unit '{companion}'",
            unit.name
        );
        if vendor.matches_vendor_unit(&companion) {
            ensure!(
                vendor.allows_vendor_edge(&companion),
                "unit '{}' implicitly activates unreviewed vendor unit '{companion}' (I3)",
                unit.name
            );
        }
    }
    Ok(())
}

fn validate_unit_kind_fields(unit: &ManagedUnitEntry) -> Result<()> {
    if let Some(rd) = &unit.runtime_directory {
        validate_strict_runtime_directory(rd).with_context(|| format!("unit '{}'", unit.name))?;
    }
    if let Some(sock) = &unit.socket_listen_stream {
        validate_strict_runtime_socket_or_path(sock)
            .with_context(|| format!("unit '{}' ListenStream", unit.name))?;
    }
    if let Some(pe) = &unit.path_exists {
        validate_strict_runtime_socket_or_path(pe)
            .with_context(|| format!("unit '{}' PathExists", unit.name))?;
    }
    if let Some(user) = &unit.user {
        ensure!(
            !user.is_empty()
                && user.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'_'
                    || b == b'-'),
            "unit '{}' has invalid User='{user}'",
            unit.name
        );
    }
    for (k, v) in &unit.environment {
        ensure!(
            !k.is_empty()
                && k.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
            "unit '{}' has invalid environment variable name '{k}'",
            unit.name
        );
        ensure!(
            !v.chars().any(|c| c.is_ascii_control()),
            "unit '{}' environment '{k}' contains control characters",
            unit.name
        );
    }

    if let Some(cal) = &unit.timer_on_calendar {
        validate_systemd_on_calendar(cal)
            .with_context(|| format!("unit '{}' OnCalendar", unit.name))?;
    }
    if let Some(act) = &unit.timer_on_active_sec {
        parse_systemd_timespan_usec(act)
            .with_context(|| format!("unit '{}' OnActiveSec", unit.name))?;
    }
    if let Some(acc) = &unit.timer_accuracy_sec {
        parse_systemd_timespan_usec(acc)
            .with_context(|| format!("unit '{}' AccuracySec", unit.name))?;
    }
    if unit.kind == ManagedUnitKind::Timer && !unit.inert {
        ensure!(
            unit.timer_on_calendar.is_some() || unit.timer_on_active_sec.is_some(),
            "timer unit '{}' must declare OnCalendar or OnActiveSec",
            unit.name
        );
    }

    if unit.kind == ManagedUnitKind::Service && !unit.inert {
        validate_service_kind_fields(unit)?;
    }
    Ok(())
}

fn validate_service_kind_fields(unit: &ManagedUnitEntry) -> Result<()> {
    ensure!(
        unit.exec.is_some(),
        "non-inert service '{}' must declare exec",
        unit.name
    );
    let stop = unit.timeout_stop_secs.with_context(|| {
        format!(
            "non-inert service '{}' missing finite timeout_stop_secs",
            unit.name
        )
    })?;
    ensure!(
        (1..=300).contains(&stop),
        "service '{}' timeout_stop_secs={stop} must be in 1..=300",
        unit.name
    );
    let abort = unit.timeout_abort_secs.with_context(|| {
        format!(
            "non-inert service '{}' missing finite timeout_abort_secs",
            unit.name
        )
    })?;
    ensure!(
        (1..=300).contains(&abort),
        "service '{}' timeout_abort_secs={abort} must be in 1..=300",
        unit.name
    );
    // S8: Enforce finite positive TimeoutStartSec for restart-on-change oneshots (I5).
    if unit.service_type == Some(ManagedServiceType::Oneshot)
        && unit.restart_policy == ManagedRestartPolicy::RestartOnChange
    {
        let start = unit.timeout_start_secs.with_context(|| {
            format!(
                "restart-on-change oneshot '{}' missing finite timeout_start_secs",
                unit.name
            )
        })?;
        ensure!(
            (1..=60).contains(&start),
            "restart-on-change oneshot '{}' timeout_start_secs={start} must be in 1..=60",
            unit.name
        );
    }
    if let Some(ManagedUnitExec::Static { binary, .. }) = &unit.exec {
        ensure!(
            binary.starts_with('/')
                && !binary.contains("..")
                && !binary.chars().any(|c| c.is_ascii_control()),
            "service '{}' static binary '{binary}' must be a normalized absolute path",
            unit.name
        );
    }
    Ok(())
}

/// Checks transitive stop/restart propagation from any `RestartOnChange` unit
/// to any `NeverRestartLive` unit across `PartOf=`, `BindsTo=`, `Requires=`,
/// `Requisite=`, `RequiredBy=`, and `Conflicts=` edges, preserving external /
/// vendor intermediate vertices and resolving both managed and reviewed vendor
/// aliases (`R3-9`, `S7`, `R2-4`).
pub fn check_never_restart_live_propagation<'a>(
    units: &'a [ManagedUnitEntry],
    vendor: &'a VendorUnitsIndex,
) -> Vec<String> {
    let mut alias_to_canonical: BTreeMap<&'a str, &'a str> = BTreeMap::new();
    let mut by_name: BTreeMap<&'a str, &'a ManagedUnitEntry> = BTreeMap::new();
    for u in units {
        by_name.insert(u.name.as_str(), u);
        alias_to_canonical.insert(u.name.as_str(), u.name.as_str());
        for a in &u.aliases {
            alias_to_canonical.insert(a.as_str(), u.name.as_str());
        }
    }
    let resolve = |raw: &'a str| -> &'a str {
        alias_to_canonical
            .get(raw)
            .copied()
            .unwrap_or_else(|| vendor.canonicalize_vendor_unit(raw))
    };

    // Directed edge `src -> dst` means stopping/restarting `src` propagates
    // stop/restart to `dst` in systemd, including through vendor/external vertices (S7):
    // - `dst` has PartOf=src / BindsTo=src / Requires=src / Requisite=src => src -> dst
    // - `src` has RequiredBy=dst => dst has effective Requires=src => src -> dst
    // - `src` has Conflicts=dst (or `dst` has Conflicts=src) => src <-> dst
    let mut adj: BTreeMap<&str, Vec<(&str, &'static str)>> = BTreeMap::new();
    for u in units {
        let u_name = u.name.as_str();
        for (dir, list) in [
            ("PartOf", &u.part_of),
            ("BindsTo", &u.binds_to),
            ("Requires", &u.requires),
            ("Requisite", &u.requisite),
        ] {
            for dep in list {
                let dep_canon = resolve(dep);
                if dep_canon != u_name {
                    adj.entry(dep_canon).or_default().push((u_name, dir));
                }
            }
        }
        for req_target in &u.required_by {
            let target_canon = resolve(req_target);
            if target_canon != u_name {
                adj.entry(u_name)
                    .or_default()
                    .push((target_canon, "RequiredBy"));
            }
        }
        for conf in &u.conflicts {
            let conf_canon = resolve(conf);
            if conf_canon != u_name {
                adj.entry(u_name)
                    .or_default()
                    .push((conf_canon, "Conflicts"));
                adj.entry(conf_canon)
                    .or_default()
                    .push((u_name, "Conflicts"));
            }
        }
    }

    let mut violations = Vec::new();
    for start in units {
        if start.restart_policy != ManagedRestartPolicy::RestartOnChange || start.inert {
            continue;
        }
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<(&str, Vec<String>)> = VecDeque::new();
        visited.insert(start.name.as_str());
        queue.push_back((start.name.as_str(), vec![start.name.clone()]));
        while let Some((cur, path)) = queue.pop_front() {
            if let Some(neighbors) = adj.get(cur) {
                for &(next, via) in neighbors {
                    if !visited.insert(next) {
                        continue;
                    }
                    let mut next_path = path.clone();
                    next_path.push(format!("--({via})--> {next}"));
                    if let Some(target_unit) = by_name.get(next)
                        && target_unit.restart_policy == ManagedRestartPolicy::NeverRestartLive
                    {
                        violations.push(format!(
                            "restart-on-change unit '{}' propagates stop/restart to never-restart-live unit '{}': {}",
                            start.name,
                            target_unit.name,
                            next_path.join(" ")
                        ));
                    }
                    queue.push_back((next, next_path));
                }
            }
        }
    }
    violations
}

/// Resolves every `AppRef` against the verified mounted `apps` root (`I12`) and
/// renders the deterministic generator output tree (`M2_SPEC.md` §5.2).
pub fn render_resolved_units(
    manifest: &UnitsManifest,
    apps_entries: &BTreeMap<String, AppEntry>,
    apps_mount_root: &Path,
    runtime_apps_prefix: &str,
    vendor: &VendorUnitsIndex,
) -> Result<RenderedGeneratorTree> {
    validate_units_manifest(manifest, vendor)?;

    let mut files = BTreeMap::new();
    let mut symlinks = BTreeMap::new();

    for unit in &manifest.units {
        if unit.inert {
            continue;
        }
        let unit_text =
            render_single_unit_file(unit, apps_entries, apps_mount_root, runtime_apps_prefix)?;
        ensure!(
            files.insert(unit.name.clone(), unit_text).is_none(),
            "generator file collision for '{}'",
            unit.name
        );
        for target in &unit.wanted_by {
            let link_rel = format!("{target}.wants/{}", unit.name);
            ensure!(
                symlinks
                    .insert(link_rel.clone(), format!("../{}", unit.name))
                    .is_none(),
                "generator symlink collision for '{link_rel}'"
            );
        }
        for target in &unit.required_by {
            let link_rel = format!("{target}.requires/{}", unit.name);
            ensure!(
                symlinks
                    .insert(link_rel.clone(), format!("../{}", unit.name))
                    .is_none(),
                "generator symlink collision for '{link_rel}'"
            );
        }
        for alias in &unit.aliases {
            ensure!(
                symlinks.insert(alias.clone(), unit.name.clone()).is_none(),
                "generator alias collision for '{alias}'"
            );
        }
    }

    for mask in &manifest.masks {
        ensure!(
            !files.contains_key(mask) && !symlinks.contains_key(mask),
            "generator mask collision for '{mask}'"
        );
        symlinks.insert(mask.clone(), "/dev/null".to_string());
    }

    Ok(RenderedGeneratorTree { files, symlinks })
}

fn render_single_unit_file(
    unit: &ManagedUnitEntry,
    apps_entries: &BTreeMap<String, AppEntry>,
    apps_mount_root: &Path,
    runtime_apps_prefix: &str,
) -> Result<String> {
    let mut out = String::new();
    out.push_str("[Unit]\n");
    out.push_str(&format!("Description={}\n", unit.description));
    append_list_directives(&mut out, "After", &unit.after);
    append_list_directives(&mut out, "Before", &unit.before);
    append_list_directives(&mut out, "Wants", &unit.wants);
    append_list_directives(&mut out, "Requires", &unit.requires);
    append_list_directives(&mut out, "Requisite", &unit.requisite);
    append_list_directives(&mut out, "PartOf", &unit.part_of);
    append_list_directives(&mut out, "BindsTo", &unit.binds_to);
    append_list_directives(&mut out, "Conflicts", &unit.conflicts);

    match unit.kind {
        ManagedUnitKind::Service => {
            render_service_section(
                &mut out,
                unit,
                apps_entries,
                apps_mount_root,
                runtime_apps_prefix,
            )?;
        }
        ManagedUnitKind::Socket => {
            out.push_str("\n[Socket]\n");
            let listen = unit.socket_listen_stream.as_deref().with_context(|| {
                format!("socket unit '{}' missing socket_listen_stream", unit.name)
            })?;
            out.push_str(&format!("ListenStream={listen}\n"));
        }
        ManagedUnitKind::Timer => {
            out.push_str("\n[Timer]\n");
            if let Some(cal) = &unit.timer_on_calendar {
                out.push_str(&format!("OnCalendar={cal}\n"));
            }
            if let Some(act) = &unit.timer_on_active_sec {
                out.push_str(&format!("OnActiveSec={act}\n"));
            }
            if unit.timer_persistent {
                out.push_str("Persistent=true\n");
            }
            if let Some(acc) = &unit.timer_accuracy_sec {
                out.push_str(&format!("AccuracySec={acc}\n"));
            }
        }
        ManagedUnitKind::Path => {
            out.push_str("\n[Path]\n");
            let pe = unit
                .path_exists
                .as_deref()
                .with_context(|| format!("path unit '{}' missing path_exists", unit.name))?;
            out.push_str(&format!("PathExists={pe}\n"));
        }
        ManagedUnitKind::Target => {}
    }

    Ok(out)
}

/// Resolves a managed service unit's `ExecStart` into `(resolved_binary, args)`
/// against the verified mounted `apps` root (`I12`). Shared by both
/// `loam-generator` rendering and `loam-switch` D-Bus Stage B verification.
pub fn resolve_service_exec(
    unit: &ManagedUnitEntry,
    apps_entries: &BTreeMap<String, AppEntry>,
    apps_mount_root: &Path,
    runtime_apps_prefix: &str,
) -> Result<(String, Vec<String>)> {
    let exec = unit
        .exec
        .as_ref()
        .with_context(|| format!("service '{}' missing exec", unit.name))?;
    match exec {
        ManagedUnitExec::AppRef { app_ref, args } => {
            let entry = apps_entries.get(&app_ref.app).with_context(|| {
                format!(
                    "unit '{}' AppRef references undeclared app '{}'",
                    unit.name, app_ref.app
                )
            })?;
            let canonical_root = std::fs::canonicalize(apps_mount_root).with_context(|| {
                format!(
                    "canonicalizing apps mount root '{}'",
                    apps_mount_root.display()
                )
            })?;
            let resolved = app_ref.resolve_on_mounted_root(apps_mount_root, entry)?;
            let rel = resolved.strip_prefix(&canonical_root).with_context(|| {
                format!(
                    "stripping canonical apps root '{}' from resolved '{}'",
                    canonical_root.display(),
                    resolved.display()
                )
            })?;
            let runtime_bin = format!(
                "{}/{}",
                runtime_apps_prefix.trim_end_matches('/'),
                rel.display()
            );
            Ok((runtime_bin, args.clone()))
        }
        ManagedUnitExec::Static { binary, args } => Ok((binary.clone(), args.clone())),
    }
}

fn render_service_section(
    out: &mut String,
    unit: &ManagedUnitEntry,
    apps_entries: &BTreeMap<String, AppEntry>,
    apps_mount_root: &Path,
    runtime_apps_prefix: &str,
) -> Result<()> {
    out.push_str("\n[Service]\n");
    let stype = match unit.service_type.unwrap_or(ManagedServiceType::Simple) {
        ManagedServiceType::Simple => "simple",
        ManagedServiceType::Oneshot => "oneshot",
    };
    out.push_str(&format!("Type={stype}\n"));
    if unit.remain_after_exit {
        out.push_str("RemainAfterExit=yes\n");
    }
    if let Some(user) = &unit.user {
        out.push_str(&format!("User={user}\n"));
    }
    if let Some(rd) = &unit.runtime_directory {
        out.push_str(&format!("RuntimeDirectory={rd}\n"));
        out.push_str("RuntimeDirectoryMode=0755\n");
    }
    for (k, v) in &unit.environment {
        out.push_str(&format!(
            "Environment={}\n",
            systemd_quote_env_assignment(k, v)?
        ));
    }

    let (resolved_bin, args) =
        resolve_service_exec(unit, apps_entries, apps_mount_root, runtime_apps_prefix)?;

    let mut argv = Vec::with_capacity(1 + args.len());
    argv.push(systemd_quote_exec_arg(&resolved_bin)?);
    for arg in &args {
        argv.push(systemd_quote_exec_arg(arg)?);
    }
    out.push_str(&format!("ExecStart={}\n", argv.join(" ")));

    if let Some(stop_argv) = &unit.exec_stop {
        ensure!(
            !stop_argv.is_empty(),
            "service '{}' exec_stop cannot be empty",
            unit.name
        );
        let quoted: Result<Vec<String>> = stop_argv
            .iter()
            .map(|a| systemd_quote_exec_arg(a))
            .collect();
        out.push_str(&format!("ExecStop={}\n", quoted?.join(" ")));
    }
    if let Some(t_start) = unit.timeout_start_secs {
        out.push_str(&format!("TimeoutStartSec={t_start}s\n"));
    }
    if let Some(t_stop) = unit.timeout_stop_secs {
        out.push_str(&format!("TimeoutStopSec={t_stop}s\n"));
    }
    if let Some(t_abort) = unit.timeout_abort_secs {
        out.push_str(&format!("TimeoutAbortSec={t_abort}s\n"));
    }
    Ok(())
}

fn append_list_directives(out: &mut String, key: &str, values: &[String]) {
    if !values.is_empty() {
        out.push_str(&format!("{key}={}\n", values.join(" ")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vendor_units::GeneratorAllowlist;

    fn sample_vendor() -> VendorUnitsIndex {
        VendorUnitsIndex {
            schema: 1,
            vendor_unit_names: BTreeSet::from([
                "auditd.service".into(),
                "basic.target".into(),
                "dbus-broker.service".into(),
                "dbus.service".into(),
                "local-fs.target".into(),
                "multi-user.target".into(),
                "systemd-sysusers.service".into(),
            ]),
            allowed_vendor_edges: BTreeSet::from([
                "basic.target".into(),
                "dbus-broker.service".into(),
                "dbus.service".into(),
                "local-fs.target".into(),
                "multi-user.target".into(),
            ]),
            vendor_aliases: BTreeMap::from([("dbus.service".into(), "dbus-broker.service".into())]),
            generator_allowlist: GeneratorAllowlist::default(),
        }
    }

    fn base_service(name: &str, policy: ManagedRestartPolicy) -> ManagedUnitEntry {
        ManagedUnitEntry {
            name: name.into(),
            kind: ManagedUnitKind::Service,
            description: format!("Test {name}"),
            service_type: Some(ManagedServiceType::Simple),
            restart_policy: policy,
            inert: false,
            exec: Some(ManagedUnitExec::Static {
                binary: "/usr/bin/true".into(),
                args: Vec::new(),
            }),
            exec_stop: None,
            user: None,
            runtime_directory: Some("demo".into()),
            environment: BTreeMap::new(),
            timeout_stop_secs: Some(15),
            timeout_abort_secs: Some(5),
            timeout_start_secs: None,
            remain_after_exit: false,
            wanted_by: vec!["multi-user.target".into()],
            required_by: Vec::new(),
            after: vec!["local-fs.target".into()],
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
    fn strict_path_grammar_rejects_var_run_symlink_colon_specifiers_and_reserved_etc() {
        assert!(validate_strict_runtime_directory("m1-probe").is_ok());
        assert!(validate_strict_runtime_directory("m1-probe/sub").is_ok());
        for bad in [
            "loam",
            "loam/tx",
            "ok:loam/tx",
            "ok loam/tx",
            "%t/loam",
            "systemd/foo",
            "../escape",
            "/abs",
        ] {
            assert!(
                validate_strict_runtime_directory(bad).is_err(),
                "expected bad RuntimeDirectory rejected: {bad}"
            );
        }

        assert!(validate_strict_runtime_socket_or_path("/run/m1-probe/probe.sock").is_ok());
        for bad in [
            "/var/run/loam/tx.sock",
            "/var/run/m1-probe/probe.sock",
            "/run/loam/tx.sock",
            "/run/systemd/private",
            "/run/m1-probe/../loam/x",
            "/run/m1-probe/%t.sock",
            "/etc/loam/boot.json",
        ] {
            assert!(
                validate_strict_runtime_socket_or_path(bad).is_err(),
                "expected bad runtime path rejected: {bad}"
            );
        }

        assert!(validate_live_etc_rel_path("loam/boot.json").is_ok());
        assert!(validate_live_etc_rel_path("systemd/user.conf.d/50-loam.conf").is_ok());
        for bad in [
            "systemd/system/evil.service",
            "systemd/system-generators/evil",
            "systemd/system.conf",
            "systemd/logind.conf",
            "passwd",
            "nsswitch.conf",
            "fstab",
            "crypttab",
            "udev/rules.d/99-custom.rules",
            "ld.so.preload",
            "ld.so.conf.d/evil.conf",
            "pam.d/system-auth",
            ".loam-etc-trash/x",
        ] {
            assert!(
                validate_live_etc_rel_path(bad).is_err(),
                "expected bad live /etc path rejected: {bad}"
            );
        }
    }

    #[test]
    fn enforces_reserved_edges_vendor_namespace_indirect_enablement_and_transitive_continuity() {
        let vendor = sample_vendor();

        // Valid baseline passes.
        let ok = UnitsManifest {
            schema: 1,
            units: vec![
                base_service("m1-probe.service", ManagedRestartPolicy::RestartOnChange),
                base_service("m2-worker.service", ManagedRestartPolicy::NeverRestartLive),
            ],
            masks: vec!["systemd-sysusers.service".into()],
        };
        validate_units_manifest(&ok, &vendor).unwrap();

        // Reserved edge rejected.
        let mut bad_edge = ok.clone();
        bad_edge.units[0]
            .before
            .push("loam-revert@abc.service".into());
        assert!(validate_units_manifest(&bad_edge, &vendor).is_err());

        // Vendor unit collision rejected.
        let mut bad_vendor_name = ok.clone();
        bad_vendor_name.units[0].name = "dbus.service".into();
        assert!(validate_units_manifest(&bad_vendor_name, &vendor).is_err());

        // Indirect vendor enablement (Wants=auditd.service) rejected (R3-11).
        let mut bad_vendor_edge = ok.clone();
        bad_vendor_edge.units[0].wants.push("auditd.service".into());
        assert!(validate_units_manifest(&bad_vendor_edge, &vendor).is_err());

        // S5: Implicit companion vendor activation (auditd.timer -> auditd.service) rejected.
        let mut bad_timer = base_service("auditd.timer", ManagedRestartPolicy::RestartOnChange);
        bad_timer.kind = ManagedUnitKind::Timer;
        bad_timer.service_type = None;
        bad_timer.exec = None;
        bad_timer.runtime_directory = None;
        bad_timer.timeout_stop_secs = None;
        bad_timer.timeout_abort_secs = None;
        bad_timer.timer_on_active_sec = Some("1s".into());
        bad_timer.wanted_by = vec!["multi-user.target".into()];
        let mut bad_companion = ok.clone();
        bad_companion.units.push(bad_timer.clone());
        assert!(validate_units_manifest(&bad_companion, &vendor).is_err());

        // S6: Timer directive newline/continuation injection rejected.
        let mut bad_cal_timer = bad_timer;
        bad_cal_timer.name = "custom-job.timer".into();
        bad_cal_timer.timer_on_active_sec = Some("1s\nExecStart=/bin/sh".into());
        let mut bad_timer_m = ok.clone();
        bad_timer_m.units.push(bad_cal_timer);
        assert!(validate_units_manifest(&bad_timer_m, &vendor).is_err());

        // S8: Restartable oneshot missing TimeoutStartSec rejected in shared validator.
        let mut bad_oneshot = ok.clone();
        bad_oneshot.units[0].service_type = Some(ManagedServiceType::Oneshot);
        bad_oneshot.units[0].timeout_start_secs = None;
        assert!(validate_units_manifest(&bad_oneshot, &vendor).is_err());
    }

    #[test]
    fn rejects_direct_required_by_alias_and_transitive_never_restart_live_propagation() {
        let vendor = sample_vendor();
        let ok = UnitsManifest {
            schema: 1,
            units: vec![
                base_service("m1-probe.service", ManagedRestartPolicy::RestartOnChange),
                base_service("m2-worker.service", ManagedRestartPolicy::NeverRestartLive),
            ],
            masks: vec!["systemd-sysusers.service".into()],
        };
        // S7 & S19: Direct, RequiredBy, alias, and true multi-hop transitive propagation.
        for (label, expected_fragment, setup) in [
            (
                "PartOf",
                "m1-probe.service --(PartOf)--> m2-worker.service",
                Box::new(|u: &mut Vec<ManagedUnitEntry>| {
                    u[1].part_of.push("probe-alias.service".into());
                }) as Box<dyn Fn(&mut Vec<ManagedUnitEntry>)>,
            ),
            (
                "BindsTo",
                "m1-probe.service --(BindsTo)--> m2-worker.service",
                Box::new(|u: &mut Vec<ManagedUnitEntry>| {
                    u[1].binds_to.push("m1-probe.service".into());
                }),
            ),
            (
                "Requires",
                "m1-probe.service --(Requires)--> m2-worker.service",
                Box::new(|u: &mut Vec<ManagedUnitEntry>| {
                    u[1].requires.push("m1-probe.service".into());
                }),
            ),
            (
                "RequiredBy",
                "m1-probe.service --(RequiredBy)--> m2-worker.service",
                Box::new(|u: &mut Vec<ManagedUnitEntry>| {
                    u[0].required_by.push("m2-worker.service".into());
                }),
            ),
            (
                "Conflicts",
                "m1-probe.service --(Conflicts)--> m2-worker.service",
                Box::new(|u: &mut Vec<ManagedUnitEntry>| {
                    u[0].conflicts.push("m2-worker.service".into());
                }),
            ),
            (
                "Transitive",
                "m1-probe.service --(Requires)--> mid.service --(PartOf)--> m2-worker.service",
                Box::new(|u: &mut Vec<ManagedUnitEntry>| {
                    let mut mid =
                        base_service("mid.service", ManagedRestartPolicy::RestartOnChange);
                    mid.requires.push("m1-probe.service".into());
                    u[1].part_of.push("mid.service".into());
                    u.push(mid);
                }),
            ),
            (
                "VendorIntermediate",
                "m1-probe.service --(RequiredBy)--> multi-user.target --(PartOf)--> m2-worker.service",
                Box::new(|u: &mut Vec<ManagedUnitEntry>| {
                    u[0].required_by.push("multi-user.target".into());
                    u[1].part_of.push("multi-user.target".into());
                }),
            ),
            (
                "VendorAliasIntermediate",
                "m1-probe.service --(RequiredBy)--> dbus-broker.service --(PartOf)--> m2-worker.service",
                Box::new(|u: &mut Vec<ManagedUnitEntry>| {
                    u[0].required_by.push("dbus.service".into());
                    u[1].part_of.push("dbus-broker.service".into());
                }),
            ),
        ] {
            let mut m = ok.clone();
            m.units[0].aliases.push("probe-alias.service".into());
            setup(&mut m.units);
            let err = validate_units_manifest(&m, &vendor)
                .expect_err(&format!("expected {label} propagation to be rejected"));
            assert!(
                format!("{err:#}").contains(expected_fragment),
                "{label}: expected path '{expected_fragment}', got: {err:#}"
            );
        }
    }
}
