//! Stage B systemd D-Bus effective unit verification (`M2_SPEC.md` §4.2 &
//! §5.2 Stage B step 4, `R3-12`).
//!
//! Queries systemd PID 1 via `zbus` (system bus or `/run/systemd/private` p2p)
//! to verify:
//! - Every non-inert managed unit (`LoadState`, `FragmentPath`, `DropInPaths`,
//!   `Names`, exact declared + documented implicit dependency edges,
//!   `WantedBy`/`RequiredBy` target wiring, and per-unit-kind properties),
//! - Every declared & boot-critical vendor mask (`LoadState == "masked"`),
//! - Concrete trusted recovery instances (`loam-revert@<tag>.service`,
//!   `loam-revert-escalate@<tag>.service`, `loam-boot-verify.service`),
//! - Every forbidden bare reserved unit (`LoadState == "not-found"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use loam_core::app_ref::AppEntry;
use loam_core::manifests::{FORBIDDEN_BARE_RESERVED_UNITS, TrustedInitrdProbe};
use loam_core::systemd::{
    canonicalize_systemd_on_calendar, parse_systemd_timespan_usec, systemd_expected_loaded_exec_arg,
};
use loam_core::units_manifest::{
    ManagedServiceType, ManagedUnitEntry, ManagedUnitKind, UnitsManifest, resolve_service_exec,
};
use loam_core::vendor_units::VendorUnitsIndex;

use crate::dbus_systemd::{SystemdClient, TimerProperties, UnitProperties};

pub struct StageBVerifyContext<'a> {
    pub manifest: &'a UnitsManifest,
    pub vendor_index: &'a VendorUnitsIndex,
    pub apps_entries: &'a BTreeMap<String, AppEntry>,
    pub apps_mount_root: &'a Path,
    pub runtime_apps_prefix: &'a str,
    pub boot_critical_masks: &'a [String],
    pub trusted_initrd_probe: Option<&'a TrustedInitrdProbe>,
    pub recovery_instance_tag: &'a str,
}

/// Verifies every managed unit, mask, trusted recovery template instance, and
/// forbidden bare reserved unit against live PID 1 via resilient D-Bus (`R2-6`).
pub fn verify_systemd_stage_b(
    client: &mut SystemdClient,
    ctx: &StageBVerifyContext<'_>,
) -> Result<()> {
    let expected_graph =
        build_expected_effective_edges(ctx.manifest, ctx.vendor_index, ctx.trusted_initrd_probe);

    for unit in &ctx.manifest.units {
        if unit.inert {
            continue;
        }
        let expected = expected_graph
            .get(&unit.name)
            .with_context(|| format!("missing expected edge set for '{}'", unit.name))?;
        verify_managed_unit(client, unit, expected, ctx)
            .with_context(|| format!("verifying managed unit '{}'", unit.name))?;
    }

    let mut all_masks: BTreeSet<&str> = ctx.manifest.masks.iter().map(String::as_str).collect();
    for m in ctx.boot_critical_masks {
        all_masks.insert(m.as_str());
    }
    for mask in all_masks {
        let path = client.load_unit_resilient(mask)?;
        let props = client.get_unit_properties_resilient(&path.as_ref())?;
        ensure!(
            props.load_state == "masked",
            "expected masked unit '{mask}' to have LoadState='masked', got '{}'",
            props.load_state
        );
    }

    verify_trusted_recovery_units(client, ctx.recovery_instance_tag)?;
    verify_forbidden_bare_reserved_units(client)?;
    Ok(())
}

fn verify_managed_unit(
    client: &mut SystemdClient,
    unit: &ManagedUnitEntry,
    expected_edges: &ExpectedEdges,
    ctx: &StageBVerifyContext<'_>,
) -> Result<()> {
    let obj_path = client.load_unit_resilient(&unit.name)?;
    let props = client.get_unit_properties_resilient(&obj_path.as_ref())?;

    ensure!(
        props.load_state == "loaded",
        "unit '{}' LoadState '{}' != 'loaded'",
        unit.name,
        props.load_state
    );
    let expected_fragment = format!("/run/systemd/generator/{}", unit.name);
    ensure!(
        props.fragment_path == expected_fragment,
        "unit '{}' FragmentPath '{}' != expected '{}'",
        unit.name,
        props.fragment_path,
        expected_fragment
    );
    ensure!(
        props.drop_in_paths.is_empty(),
        "unit '{}' has unexpected DropInPaths: {:?}",
        unit.name,
        props.drop_in_paths
    );

    let mut expected_names: BTreeSet<String> = unit.aliases.iter().cloned().collect();
    expected_names.insert(unit.name.clone());
    let actual_names: BTreeSet<String> = props.names.iter().cloned().collect();
    ensure!(
        actual_names == expected_names,
        "unit '{}' Names {:?} != expected {:?}",
        unit.name,
        actual_names,
        expected_names
    );

    verify_dependency_edges(&unit.name, &props, expected_edges)?;
    verify_target_wiring(client, unit)?;
    verify_unit_kind_props(
        client,
        &obj_path.as_ref(),
        unit,
        &props,
        &expected_fragment,
        ctx,
    )
}

fn verify_target_wiring(client: &mut SystemdClient, unit: &ManagedUnitEntry) -> Result<()> {
    for target in &unit.wanted_by {
        let t_path = client.load_unit_resilient(target)?;
        let t_props = client.get_unit_properties_resilient(&t_path.as_ref())?;
        ensure!(
            t_props.wants.iter().any(|w| w == &unit.name),
            "target '{target}' Wants does not include '{}'",
            unit.name
        );
    }
    for target in &unit.required_by {
        let t_path = client.load_unit_resilient(target)?;
        let t_props = client.get_unit_properties_resilient(&t_path.as_ref())?;
        ensure!(
            t_props.requires.iter().any(|r| r == &unit.name),
            "target '{target}' Requires does not include '{}'",
            unit.name
        );
    }
    Ok(())
}

fn verify_unit_kind_props(
    client: &mut SystemdClient,
    obj_path: &zbus::zvariant::ObjectPath<'_>,
    unit: &ManagedUnitEntry,
    props: &UnitProperties,
    expected_fragment: &str,
    ctx: &StageBVerifyContext<'_>,
) -> Result<()> {
    match unit.kind {
        ManagedUnitKind::Service => verify_service_props(
            client,
            obj_path,
            unit,
            expected_fragment,
            ctx.apps_entries,
            ctx.apps_mount_root,
            ctx.runtime_apps_prefix,
        )?,
        ManagedUnitKind::Socket => {
            let sp = client.get_socket_properties_resilient(obj_path)?;
            let expected_listen = unit
                .socket_listen_stream
                .as_deref()
                .context("socket missing listen stream")?;
            ensure!(
                sp.listen.len() == 1
                    && sp.listen[0].0 == "Stream"
                    && sp.listen[0].1 == expected_listen,
                "socket '{}' Listen {:?} != [('Stream', '{}')]",
                unit.name,
                sp.listen,
                expected_listen
            );
            let target_svc = canonicalize_unit_name(
                ctx.manifest,
                ctx.vendor_index,
                &companion_service_name(&unit.name, ".socket")?,
            );
            ensure!(
                props.triggers.iter().any(|t| t == &target_svc),
                "socket '{}' Triggers {:?} does not include '{target_svc}'",
                unit.name,
                props.triggers
            );
        }
        ManagedUnitKind::Timer => {
            let tp = client.get_timer_properties_resilient(obj_path)?;
            verify_timer_props(unit, &tp, ctx.manifest, ctx.vendor_index)?;
        }
        ManagedUnitKind::Path => {
            let pp = client.get_path_properties_resilient(obj_path)?;
            let target_svc = canonicalize_unit_name(
                ctx.manifest,
                ctx.vendor_index,
                &companion_service_name(&unit.name, ".path")?,
            );
            let expected_pe = unit
                .path_exists
                .as_deref()
                .context("path unit missing path_exists")?;
            ensure!(
                pp.unit == target_svc,
                "path '{}' Unit '{}' != expected '{target_svc}'",
                unit.name,
                pp.unit
            );
            ensure!(
                pp.paths.len() == 1
                    && pp.paths[0].0 == "PathExists"
                    && pp.paths[0].1 == expected_pe,
                "path '{}' Paths {:?} != [('PathExists', '{expected_pe}')]",
                unit.name,
                pp.paths
            );
        }
        ManagedUnitKind::Target => {}
    }

    Ok(())
}

fn verify_service_props(
    client: &mut SystemdClient,
    obj_path: &zbus::zvariant::ObjectPath<'_>,
    unit: &ManagedUnitEntry,
    fragment_path: &str,
    apps_entries: &BTreeMap<String, AppEntry>,
    apps_mount_root: &Path,
    runtime_apps_prefix: &str,
) -> Result<()> {
    let sp = client.get_service_properties_resilient(obj_path)?;
    let expected_type = match unit.service_type.unwrap_or(ManagedServiceType::Simple) {
        ManagedServiceType::Simple => "simple",
        ManagedServiceType::Oneshot => "oneshot",
    };
    ensure!(
        sp.service_type == expected_type,
        "service '{}' Type '{}' != expected '{expected_type}'",
        unit.name,
        sp.service_type
    );

    let (expected_bin, expected_args) =
        resolve_service_exec(unit, apps_entries, apps_mount_root, runtime_apps_prefix)?;
    let expected_argv = build_expected_loaded_exec_argv(&expected_bin, &expected_args);

    ensure!(
        sp.exec_start.len() == 1
            && sp.exec_start[0].path == expected_bin
            && sp.exec_start[0].argv == expected_argv,
        "service '{}' ExecStart {:?} != expected path='{}' argv={:?}",
        unit.name,
        sp.exec_start,
        expected_bin,
        expected_argv
    );

    let stop_secs = unit
        .timeout_stop_secs
        .context("service missing timeout_stop_secs")?;
    let abort_secs = unit
        .timeout_abort_secs
        .context("service missing timeout_abort_secs")?;
    ensure!(
        sp.timeout_stop_usec == stop_secs * 1_000_000,
        "service '{}' TimeoutStopUSec {} != expected {}",
        unit.name,
        sp.timeout_stop_usec,
        stop_secs * 1_000_000
    );
    ensure!(
        sp.timeout_abort_usec == abort_secs * 1_000_000,
        "service '{}' TimeoutAbortUSec {} != expected {}",
        unit.name,
        sp.timeout_abort_usec,
        abort_secs * 1_000_000
    );
    if let Some(start_secs) = unit.timeout_start_secs {
        ensure!(
            sp.timeout_start_usec == start_secs * 1_000_000,
            "service '{}' TimeoutStartUSec {} != expected {}",
            unit.name,
            sp.timeout_start_usec,
            start_secs * 1_000_000
        );
    }
    ensure!(
        sp.remain_after_exit == unit.remain_after_exit,
        "service '{}' RemainAfterExit {} != expected {}",
        unit.name,
        sp.remain_after_exit,
        unit.remain_after_exit
    );
    let expected_user = unit.user.as_deref().unwrap_or("");
    ensure!(
        sp.user == expected_user,
        "service '{}' User '{}' != expected '{expected_user}'",
        unit.name,
        sp.user
    );

    // Explicit TimeoutStopSec= and TimeoutAbortSec= lines present in fragment (M2_SPEC.md §5.2 & §7.1).
    let frag_text =
        fs::read_to_string(fragment_path).with_context(|| format!("reading '{fragment_path}'"))?;
    let stop_line = format!("TimeoutStopSec={stop_secs}s");
    let abort_line = format!("TimeoutAbortSec={abort_secs}s");
    ensure!(
        frag_text.lines().any(|l| l == stop_line),
        "fragment '{fragment_path}' missing explicit '{stop_line}'"
    );
    ensure!(
        frag_text.lines().any(|l| l == abort_line),
        "fragment '{fragment_path}' missing explicit '{abort_line}'"
    );
    Ok(())
}

/// Verifies normalized timer schedule kinds, canonical calendar expressions,
/// `OnActiveUSec` monotonic durations, and cardinality while excluding dynamic
/// next-elapse timestamps (`S13`, `R2-4`).
pub(crate) fn verify_timer_props(
    unit: &ManagedUnitEntry,
    tp: &TimerProperties,
    manifest: &UnitsManifest,
    vendor: &VendorUnitsIndex,
) -> Result<()> {
    let target_svc = canonicalize_unit_name(
        manifest,
        vendor,
        &companion_service_name(&unit.name, ".timer")?,
    );
    ensure!(
        tp.unit == target_svc,
        "timer '{}' Unit '{}' != expected '{target_svc}'",
        unit.name,
        tp.unit
    );
    ensure!(
        tp.persistent == unit.timer_persistent,
        "timer '{}' Persistent {} != expected {}",
        unit.name,
        tp.persistent,
        unit.timer_persistent
    );

    let actual_cal: Vec<(&str, &str)> = tp
        .timers_calendar
        .iter()
        .map(|(k, v, _)| (k.as_str(), v.as_str()))
        .collect();
    let expected_cal_owned: Vec<(&str, String)> = match unit.timer_on_calendar.as_deref() {
        Some(c) => vec![("OnCalendar", canonicalize_systemd_on_calendar(c)?)],
        None => Vec::new(),
    };
    let expected_cal: Vec<(&str, &str)> = expected_cal_owned
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    ensure!(
        actual_cal == expected_cal,
        "timer '{}' TimersCalendar {:?} != expected {:?}",
        unit.name,
        actual_cal,
        expected_cal
    );

    let actual_mono: Vec<(&str, u64)> = tp
        .timers_monotonic
        .iter()
        .map(|(k, us, _)| (k.as_str(), *us))
        .collect();
    let expected_mono: Vec<(&str, u64)> = match unit.timer_on_active_sec.as_deref() {
        Some(expr) => vec![("OnActiveUSec", parse_systemd_timespan_usec(expr)?)],
        None => Vec::new(),
    };
    ensure!(
        actual_mono == expected_mono,
        "timer '{}' TimersMonotonic {:?} != expected {:?}",
        unit.name,
        actual_mono,
        expected_mono
    );
    Ok(())
}

fn canonicalize_unit_name(
    manifest: &UnitsManifest,
    vendor: &VendorUnitsIndex,
    raw: &str,
) -> String {
    for u in &manifest.units {
        if !u.inert && (u.name == raw || u.aliases.iter().any(|a| a == raw)) {
            return u.name.clone();
        }
    }
    vendor.canonicalize_vendor_unit(raw).to_string()
}

/// Builds the expected D-Bus loaded `ExecStart[0].argv` matching systemd's
/// stored argv escaping (`S14`: `$$` preserved on load, expanded at exec time).
pub(crate) fn build_expected_loaded_exec_argv(bin: &str, args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(1 + args.len());
    out.push(systemd_expected_loaded_exec_arg(bin));
    for arg in args {
        out.push(systemd_expected_loaded_exec_arg(arg));
    }
    out
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ExpectedEdges {
    pub after: BTreeSet<String>,
    pub before: BTreeSet<String>,
    pub wants: BTreeSet<String>,
    pub requires: BTreeSet<String>,
    pub requisite: BTreeSet<String>,
    pub part_of: BTreeSet<String>,
    pub binds_to: BTreeSet<String>,
    pub conflicts: BTreeSet<String>,
}

/// Checks exact set equality between observed systemd D-Bus dependency edges
/// and the derived effective graph (`M2_SPEC.md` §5.2, `S10`).
pub(crate) fn verify_dependency_edges(
    unit_name: &str,
    props: &UnitProperties,
    expected: &ExpectedEdges,
) -> Result<()> {
    check_exact_edge_set(unit_name, "After", &props.after, &expected.after)?;
    check_exact_edge_set(unit_name, "Before", &props.before, &expected.before)?;
    check_exact_edge_set(unit_name, "Wants", &props.wants, &expected.wants)?;
    check_exact_edge_set(unit_name, "Requires", &props.requires, &expected.requires)?;
    check_exact_edge_set(
        unit_name,
        "Requisite",
        &props.requisite,
        &expected.requisite,
    )?;
    check_exact_edge_set(unit_name, "PartOf", &props.part_of, &expected.part_of)?;
    check_exact_edge_set(unit_name, "BindsTo", &props.binds_to, &expected.binds_to)?;
    check_exact_edge_set(
        unit_name,
        "Conflicts",
        &props.conflicts,
        &expected.conflicts,
    )?;
    Ok(())
}

fn check_exact_edge_set(
    unit_name: &str,
    prop_name: &str,
    observed: &[String],
    expected: &BTreeSet<String>,
) -> Result<()> {
    let obs_set: BTreeSet<String> = observed.iter().cloned().collect();
    if obs_set != *expected {
        let missing: Vec<&String> = expected.difference(&obs_set).collect();
        let extra: Vec<&String> = obs_set.difference(expected).collect();
        anyhow::bail!(
            "unit '{unit_name}' {prop_name} mismatch: missing={missing:?}, unexpected={extra:?} (observed={obs_set:?})"
        );
    }
    Ok(())
}

/// Derives the complete exact effective dependency graph for every non-inert
/// unit in `manifest`, canonicalizing managed and reviewed vendor aliases
/// (`R2-4`) and adding all documented systemd 263 `DefaultDependencies=yes`
/// edges (`S10`) plus directional/symmetric inverse edges (`R2-2`, `R2-3`).
pub(crate) fn build_expected_effective_edges(
    manifest: &UnitsManifest,
    vendor: &VendorUnitsIndex,
    trusted_initrd_probe: Option<&TrustedInitrdProbe>,
) -> BTreeMap<String, ExpectedEdges> {
    let mut alias_to_canon: BTreeMap<&str, &str> = BTreeMap::new();
    let mut active_units: Vec<&ManagedUnitEntry> = Vec::new();
    for u in &manifest.units {
        if u.inert {
            continue;
        }
        active_units.push(u);
        alias_to_canon.insert(u.name.as_str(), u.name.as_str());
        for a in &u.aliases {
            alias_to_canon.insert(a.as_str(), u.name.as_str());
        }
    }
    let canon = |raw: &str| -> String {
        alias_to_canon
            .get(raw)
            .copied()
            .unwrap_or_else(|| vendor.canonicalize_vendor_unit(raw))
            .to_string()
    };

    let mut graph: BTreeMap<String, ExpectedEdges> = BTreeMap::new();
    for u in &active_units {
        let mut e = ExpectedEdges::default();
        for x in &u.after {
            e.after.insert(canon(x));
        }
        for x in &u.before {
            e.before.insert(canon(x));
        }
        for x in &u.wants {
            e.wants.insert(canon(x));
        }
        for x in &u.requires {
            e.requires.insert(canon(x));
        }
        for x in &u.requisite {
            e.requisite.insert(canon(x));
        }
        for x in &u.part_of {
            e.part_of.insert(canon(x));
        }
        for x in &u.binds_to {
            e.binds_to.insert(canon(x));
        }
        for x in &u.conflicts {
            e.conflicts.insert(canon(x));
        }
        add_unit_kind_defaults(u, &canon, &mut e);
        graph.insert(u.name.clone(), e);
    }

    apply_inverse_and_target_edges(&active_units, &canon, trusted_initrd_probe, &mut graph);
    graph
}

fn apply_inverse_and_target_edges(
    active_units: &[&ManagedUnitEntry],
    canon: &impl Fn(&str) -> String,
    trusted_initrd_probe: Option<&TrustedInitrdProbe>,
    graph: &mut BTreeMap<String, ExpectedEdges>,
) {
    // Apply symmetric inverse edges between active managed units (and targets).
    for u in active_units {
        for raw in &u.after {
            let t = canon(raw);
            if let Some(te) = graph.get_mut(&t) {
                te.before.insert(u.name.clone());
            }
        }
        for raw in &u.before {
            let t = canon(raw);
            if let Some(te) = graph.get_mut(&t) {
                te.after.insert(u.name.clone());
            }
        }
        for raw in &u.wanted_by {
            let t = canon(raw);
            if let Some(te) = graph.get_mut(&t) {
                te.wants.insert(u.name.clone());
            }
        }
        for raw in &u.required_by {
            let t = canon(raw);
            if let Some(te) = graph.get_mut(&t) {
                te.requires.insert(u.name.clone());
            }
        }
        // R2-2: Conflicts= is directional in D-Bus (`unit.c`: inverse is ConflictedBy,
        // NOT Conflicts). Do NOT synthesize reciprocal Conflicts on the target unit.
        // Companion triggers (.socket/.timer/.path) imply After=<trigger> on the companion service.
        if let Ok(raw_companion) = match u.kind {
            ManagedUnitKind::Socket => companion_service_name(&u.name, ".socket"),
            ManagedUnitKind::Timer => companion_service_name(&u.name, ".timer"),
            ManagedUnitKind::Path => companion_service_name(&u.name, ".path"),
            _ => Err(anyhow::anyhow!("n/a")),
        } {
            let companion = canon(&raw_companion);
            if let Some(ce) = graph.get_mut(&companion) {
                ce.after.insert(u.name.clone());
            }
        }
    }

    // Per systemd.target(5), targets with DefaultDependencies=yes implicitly add
    // After=<unit> for every Wants=/Requires= dependency unless ordered Before=<unit>
    // (or the unit declares After=<target>), reflected as Before=<target> on <unit>.
    let target_members: Vec<(String, Vec<String>)> = active_units
        .iter()
        .filter(|u| u.kind == ManagedUnitKind::Target)
        .map(|u| {
            let e = &graph[&u.name];
            let members: Vec<String> = e
                .wants
                .union(&e.requires)
                .filter(|m| m.as_str() != "shutdown.target")
                .cloned()
                .collect();
            (u.name.clone(), members)
        })
        .collect();
    for (t_name, members) in target_members {
        for m in members {
            let skip = graph[&t_name].before.contains(&m)
                || graph.get(&m).is_some_and(|me| me.after.contains(&t_name));
            if !skip {
                graph
                    .get_mut(&t_name)
                    .expect("target")
                    .after
                    .insert(m.clone());
                if let Some(me) = graph.get_mut(&m) {
                    me.before.insert(t_name.clone());
                }
            }
        }
    }

    // External (vendor) targets listed in WantedBy=/RequiredBy= with DefaultDependencies=yes
    // similarly imply Before=<target> on the unit unless unit declares After=<target>.
    for u in active_units {
        for raw in u.wanted_by.iter().chain(u.required_by.iter()) {
            let t = canon(raw);
            if t.ends_with(".target") && !graph.contains_key(&t) {
                let ue = graph.get_mut(&u.name).expect("unit");
                if !ue.after.contains(&t) {
                    ue.before.insert(t);
                }
            }
        }
    }

    // R2-3: Authenticated initrd KVM probe unit orders After=<ordered_after_service>,
    // causing systemd to record Before=<probe> ONLY on that specific service.
    if let Some(probe) = trusted_initrd_probe
        && !probe.ordered_after_service.is_empty()
    {
        let target_svc = canon(&probe.ordered_after_service);
        if let Some(se) = graph.get_mut(&target_svc) {
            se.before.insert(probe.unit_name.clone());
        }
    }
}

fn add_unit_kind_defaults(
    unit: &ManagedUnitEntry,
    canon: &impl Fn(&str) -> String,
    out: &mut ExpectedEdges,
) {
    let insert_all = |set: &mut BTreeSet<String>, items: &[&str]| {
        for s in items {
            set.insert((*s).to_string());
        }
    };

    // Every DefaultDependencies=yes unit conflicts with and orders before shutdown.target.
    insert_all(&mut out.conflicts, &["shutdown.target"]);
    insert_all(&mut out.before, &["shutdown.target"]);

    match unit.kind {
        ManagedUnitKind::Service => {
            insert_all(
                &mut out.after,
                &[
                    "sysinit.target",
                    "basic.target",
                    "system.slice",
                    "systemd-journald.socket",
                ],
            );
            insert_all(&mut out.requires, &["sysinit.target", "system.slice"]);
            if unit.runtime_directory.is_some() {
                // Systemd skips API VFS `/run` in unit_add_mount_dependencies and
                // adds `-.mount` only to After= (root mount is never added to Requires=).
                insert_all(&mut out.after, &["-.mount"]);
            }
            for src in &unit.activation_sources {
                out.after.insert(canon(src));
            }
        }
        ManagedUnitKind::Socket => {
            // Systemd 263 socket.c + unit.c slice defaults (S10).
            insert_all(
                &mut out.after,
                &["sysinit.target", "-.mount", "system.slice"],
            );
            insert_all(&mut out.requires, &["sysinit.target", "system.slice"]);
            insert_all(&mut out.before, &["sockets.target"]);
            if let Ok(svc) = companion_service_name(&unit.name, ".socket") {
                out.before.insert(canon(&svc));
            }
        }
        ManagedUnitKind::Timer => {
            // Systemd 263 timer.c defaults (S10).
            insert_all(&mut out.after, &["sysinit.target"]);
            insert_all(&mut out.requires, &["sysinit.target"]);
            insert_all(&mut out.before, &["timers.target"]);
            if unit.timer_on_calendar.is_some() {
                insert_all(&mut out.after, &["time-set.target", "time-sync.target"]);
            }
            if unit.timer_persistent {
                // Systemd 263 timer_add_default_dependencies adds RequiresMountsFor=
                // for /var/lib/systemd/timers (which resolves to `-.mount` on the root
                // filesystem), without adding an unconditional `After=local-fs.target`.
                insert_all(&mut out.after, &["-.mount"]);
            }
            if let Ok(svc) = companion_service_name(&unit.name, ".timer") {
                out.before.insert(canon(&svc));
            }
        }
        ManagedUnitKind::Path => {
            // Systemd 263 path.c defaults (S10).
            insert_all(&mut out.after, &["sysinit.target", "-.mount"]);
            insert_all(&mut out.requires, &["sysinit.target"]);
            insert_all(&mut out.before, &["paths.target"]);
            if let Ok(svc) = companion_service_name(&unit.name, ".path") {
                out.before.insert(canon(&svc));
            }
        }
        ManagedUnitKind::Target => {}
    }
}

pub(crate) fn verify_trusted_recovery_units(client: &mut SystemdClient, tag: &str) -> Result<()> {
    verify_trusted_template_instance(
        client,
        &format!("loam-revert@{tag}.service"),
        "/usr/lib/systemd/system/loam-revert@.service",
        &["/usr/bin/loam-switch", "internal-revert", "--tx", tag],
        (105_000_000, 90_000_000, 10_000_000, Some(5_000_000)),
    )?;
    verify_trusted_template_instance(
        client,
        &format!("loam-revert-escalate@{tag}.service"),
        "/usr/lib/systemd/system/loam-revert-escalate@.service",
        &[
            "/usr/bin/loam-switch",
            "internal-escalate-reboot",
            "--tx",
            tag,
        ],
        (20_000_000, 15_000_000, 5_000_000, None),
    )?;
    verify_boot_verify_service(client)
}

fn verify_trusted_template_instance(
    client: &mut SystemdClient,
    unit_name: &str,
    expected_fragment: &str,
    expected_argv: &[&str],
    timeouts: (u64, u64, u64, Option<u64>),
) -> Result<()> {
    let (job_usec, start_usec, stop_usec, abort_usec) = timeouts;
    let path = client.load_unit_resilient(unit_name)?;
    let u = client.get_unit_properties_resilient(&path.as_ref())?;
    let s = client.get_service_properties_resilient(&path.as_ref())?;
    ensure!(
        u.load_state == "loaded"
            && u.fragment_path == expected_fragment
            && u.drop_in_paths.is_empty(),
        "trusted unit '{unit_name}' provenance invalid (load={}, frag={}, dropins={:?})",
        u.load_state,
        u.fragment_path,
        u.drop_in_paths
    );
    ensure!(
        u.failure_action == "reboot-force"
            && u.job_timeout_action == "reboot-force"
            && u.job_timeout_usec == job_usec,
        "trusted unit '{unit_name}' reboot/timeout actions invalid (fail={}, job_act={}, job_usec={})",
        u.failure_action,
        u.job_timeout_action,
        u.job_timeout_usec
    );
    ensure!(
        s.managed_oom_preference == "omit"
            && s.timeout_start_usec == start_usec
            && s.timeout_stop_usec == stop_usec
            && abort_usec.is_none_or(|a| s.timeout_abort_usec == a),
        "trusted unit '{unit_name}' service timeouts/oom invalid"
    );
    let exp_vec: Vec<String> = expected_argv.iter().map(|a| (*a).to_string()).collect();
    ensure!(
        s.exec_start.len() == 1
            && s.exec_start[0].path == "/usr/bin/loam-switch"
            && s.exec_start[0].argv == exp_vec,
        "trusted unit '{unit_name}' ExecStart mismatch: {:?}",
        s.exec_start
    );
    Ok(())
}

fn verify_boot_verify_service(client: &mut SystemdClient) -> Result<()> {
    let bv_path = client.load_unit_resilient("loam-boot-verify.service")?;
    let bv_u = client.get_unit_properties_resilient(&bv_path.as_ref())?;
    let bv_s = client.get_service_properties_resilient(&bv_path.as_ref())?;
    ensure!(
        bv_u.load_state == "loaded"
            && bv_u.fragment_path == "/usr/lib/systemd/system/loam-boot-verify.service"
            && bv_u.drop_in_paths.is_empty(),
        "trusted unit 'loam-boot-verify.service' provenance invalid"
    );
    ensure!(
        bv_s.managed_oom_preference == "omit" && bv_s.timeout_start_usec == 30_000_000,
        "trusted unit 'loam-boot-verify.service' timeouts/oom invalid"
    );
    let exp_bv_argv = vec![
        "/usr/bin/loam-switch".to_string(),
        "internal-verify-boot".to_string(),
    ];
    ensure!(
        bv_s.exec_start.len() == 1
            && bv_s.exec_start[0].path == "/usr/bin/loam-switch"
            && bv_s.exec_start[0].argv == exp_bv_argv,
        "trusted unit 'loam-boot-verify.service' ExecStart mismatch: {:?}",
        bv_s.exec_start
    );

    let mu_path = client.load_unit_resilient("multi-user.target")?;
    let mu_u = client.get_unit_properties_resilient(&mu_path.as_ref())?;
    ensure!(
        mu_u.requires
            .iter()
            .any(|r| r == "loam-boot-verify.service"),
        "multi-user.target does not require loam-boot-verify.service"
    );
    Ok(())
}

fn verify_forbidden_bare_reserved_units(client: &mut SystemdClient) -> Result<()> {
    for name in FORBIDDEN_BARE_RESERVED_UNITS {
        let path = client.load_unit_resilient(name)?;
        let props = client.get_unit_properties_resilient(&path.as_ref())?;
        ensure!(
            props.load_state == "not-found",
            "forbidden bare reserved unit '{name}' must have LoadState='not-found', got '{}'",
            props.load_state
        );
    }
    Ok(())
}

fn companion_service_name(name: &str, suffix: &str) -> Result<String> {
    let stem = name
        .strip_suffix(suffix)
        .with_context(|| format!("unit '{name}' missing expected suffix '{suffix}'"))?;
    Ok(format!("{stem}.service"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use loam_core::units_manifest::{ManagedRestartPolicy, ManagedUnitExec};

    fn sample_service() -> ManagedUnitEntry {
        ManagedUnitEntry {
            name: "m1-probe.service".to_string(),
            kind: ManagedUnitKind::Service,
            description: "Probe".to_string(),
            service_type: Some(ManagedServiceType::Simple),
            restart_policy: ManagedRestartPolicy::RestartOnChange,
            inert: false,
            exec: Some(ManagedUnitExec::Static {
                binary: "/usr/bin/true".to_string(),
                args: Vec::new(),
            }),
            exec_stop: None,
            user: None,
            runtime_directory: Some("m1-probe".to_string()),
            environment: BTreeMap::new(),
            timeout_stop_secs: Some(15),
            timeout_abort_secs: Some(5),
            timeout_start_secs: None,
            remain_after_exit: false,
            wanted_by: vec!["multi-user.target".to_string()],
            required_by: Vec::new(),
            after: vec!["local-fs.target".to_string()],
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

    fn base_props() -> UnitProperties {
        UnitProperties {
            load_state: "loaded".to_string(),
            active_state: "active".to_string(),
            sub_state: "running".to_string(),
            fragment_path: "/run/systemd/generator/m1-probe.service".to_string(),
            drop_in_paths: Vec::new(),
            names: vec!["m1-probe.service".to_string()],
            after: vec![
                "local-fs.target".to_string(),
                "sysinit.target".to_string(),
                "basic.target".to_string(),
                "system.slice".to_string(),
                "systemd-journald.socket".to_string(),
                "-.mount".to_string(),
            ],
            before: vec![
                "shutdown.target".to_string(),
                "multi-user.target".to_string(),
            ],
            wants: Vec::new(),
            requires: vec!["sysinit.target".to_string(), "system.slice".to_string()],
            requisite: Vec::new(),
            part_of: Vec::new(),
            binds_to: Vec::new(),
            conflicts: vec!["shutdown.target".to_string()],
            triggers: Vec::new(),
            failure_action: "none".to_string(),
            job_timeout_usec: u64::MAX,
            job_timeout_action: "none".to_string(),
            invocation_id: Vec::new(),
        }
    }

    fn sample_vendor_with_alias() -> VendorUnitsIndex {
        VendorUnitsIndex {
            schema: 1,
            vendor_unit_names: BTreeSet::from([
                "dbus-broker.service".into(),
                "dbus.service".into(),
                "local-fs.target".into(),
                "multi-user.target".into(),
            ]),
            allowed_vendor_edges: BTreeSet::from([
                "dbus-broker.service".into(),
                "dbus.service".into(),
                "local-fs.target".into(),
                "multi-user.target".into(),
            ]),
            vendor_aliases: BTreeMap::from([("dbus.service".into(), "dbus-broker.service".into())]),
            generator_allowlist: Default::default(),
        }
    }

    fn non_service_unit(name: &str, kind: ManagedUnitKind) -> ManagedUnitEntry {
        let mut u = sample_service();
        u.name = name.into();
        u.kind = kind;
        u.service_type = None;
        u.exec = None;
        u.runtime_directory = None;
        u.timeout_stop_secs = None;
        u.timeout_abort_secs = None;
        u.after = Vec::new();
        u.wanted_by = Vec::new();
        u
    }

    #[test]
    fn dependency_verifier_enforces_exact_edges_and_dollar_argv() {
        let vendor = sample_vendor_with_alias();
        let unit = sample_service();
        let m = UnitsManifest {
            schema: 1,
            units: vec![unit.clone()],
            masks: Vec::new(),
        };
        let graph = build_expected_effective_edges(&m, &vendor, None);
        let expected = &graph["m1-probe.service"];
        let props = base_props();
        verify_dependency_edges(&unit.name, &props, expected).expect("exact match should pass");

        let mut missing_default = props.clone();
        missing_default.requires.retain(|x| x != "sysinit.target");
        assert!(verify_dependency_edges(&unit.name, &missing_default, expected).is_err());

        let mut missing_decl = props.clone();
        missing_decl.after.retain(|x| x != "local-fs.target");
        assert!(verify_dependency_edges(&unit.name, &missing_decl, expected).is_err());

        let mut extra_edge = props;
        extra_edge.wants.push("auditd.service".to_string());
        assert!(verify_dependency_edges(&unit.name, &extra_edge, expected).is_err());

        let loaded = build_expected_loaded_exec_argv(
            "/opt/loam/apps/abc/bin/probe",
            &["--msg".into(), "cost=$100%".into()],
        );
        assert_eq!(
            loaded,
            vec!["/opt/loam/apps/abc/bin/probe", "--msg", "cost=$$100%"]
        );
    }

    #[test]
    fn dependency_verifier_enforces_socket_timer_path_aliases_conflicts_and_probe_isolation() {
        let vendor = sample_vendor_with_alias();
        let unit = sample_service();
        let mut svc2 = sample_service();
        svc2.name = "extra.service".into();
        svc2.after = vec!["dbus.service".into()];
        svc2.conflicts = vec!["m1-probe.service".into()];

        let mut target = non_service_unit("loam-app.target", ManagedUnitKind::Target);
        target.aliases = vec!["app-alias.target".into()];
        let mut timer = non_service_unit("m1-probe.timer", ManagedUnitKind::Timer);
        timer.wanted_by = vec!["app-alias.target".into()];
        timer.timer_on_calendar = Some("daily".into());
        timer.timer_on_active_sec = Some("90s".into());
        let mut sock = non_service_unit("m1-probe.socket", ManagedUnitKind::Socket);
        sock.socket_listen_stream = Some("/run/m1-probe/probe.sock".into());
        let mut path_u = non_service_unit("m1-probe.path", ManagedUnitKind::Path);
        path_u.path_exists = Some("/run/m1-probe/trigger".into());
        let mut dbus_timer = timer.clone();
        dbus_timer.name = "dbus.timer".into();
        dbus_timer.wanted_by = Vec::new();

        let probe = TrustedInitrdProbe {
            unit_name: "loam-m2-boot-probe.service".into(),
            unit_sha256: "a".repeat(64),
            ordered_after_service: "m1-probe.service".into(),
            wanted_by_basic: false,
        };
        let m2 = UnitsManifest {
            schema: 1,
            units: vec![
                unit,
                svc2,
                target,
                timer.clone(),
                sock,
                path_u,
                dbus_timer.clone(),
            ],
            masks: Vec::new(),
        };
        let g2 = build_expected_effective_edges(&m2, &vendor, Some(&probe));
        assert!(g2["m1-probe.socket"].after.contains("system.slice"));
        assert!(g2["m1-probe.socket"].requires.contains("system.slice"));
        assert!(g2["m1-probe.socket"].before.contains("sockets.target"));
        assert!(g2["m1-probe.timer"].before.contains("timers.target"));
        assert!(g2["m1-probe.timer"].after.contains("time-set.target"));
        assert!(g2["m1-probe.timer"].after.contains("time-sync.target"));
        assert!(g2["m1-probe.timer"].before.contains("loam-app.target"));
        assert!(g2["m1-probe.path"].before.contains("paths.target"));
        assert!(g2["loam-app.target"].wants.contains("m1-probe.timer"));
        assert!(g2["loam-app.target"].after.contains("m1-probe.timer"));
        assert!(g2["m1-probe.service"].after.contains("m1-probe.timer"));
        assert!(g2["extra.service"].conflicts.contains("m1-probe.service"));
        assert!(!g2["m1-probe.service"].conflicts.contains("extra.service"));
        assert!(
            g2["m1-probe.service"]
                .before
                .contains("loam-m2-boot-probe.service")
        );
        assert!(
            !g2["extra.service"]
                .before
                .contains("loam-m2-boot-probe.service")
        );
        assert!(g2["extra.service"].after.contains("dbus-broker.service"));
        assert!(!g2["extra.service"].after.contains("dbus.service"));
        assert!(g2["dbus.timer"].before.contains("dbus-broker.service"));

        let ok_tp = TimerProperties {
            unit: "m1-probe.service".into(),
            persistent: false,
            timers_calendar: vec![("OnCalendar".into(), "*-*-* 00:00:00".into(), 12345)],
            timers_monotonic: vec![("OnActiveUSec".into(), 90_000_000, 67890)],
            next_elapse_usec_monotonic: 0,
        };
        verify_timer_props(&timer, &ok_tp, &m2, &vendor).unwrap();
        let dbus_tp = TimerProperties {
            unit: "dbus-broker.service".into(),
            persistent: false,
            timers_calendar: vec![("OnCalendar".into(), "*-*-* 00:00:00".into(), 12345)],
            timers_monotonic: vec![("OnActiveUSec".into(), 90_000_000, 67890)],
            next_elapse_usec_monotonic: 0,
        };
        verify_timer_props(&dbus_timer, &dbus_tp, &m2, &vendor).unwrap();
        let mut raw_cal = ok_tp.clone();
        raw_cal.timers_calendar[0].1 = "daily".into();
        assert!(verify_timer_props(&timer, &raw_cal, &m2, &vendor).is_err());
        let mut wrong_key = ok_tp.clone();
        wrong_key.timers_monotonic[0].0 = "OnActiveSec".into();
        assert!(verify_timer_props(&timer, &wrong_key, &m2, &vendor).is_err());
        let mut wrong_interval = ok_tp.clone();
        wrong_interval.timers_monotonic[0].1 = 10_000_000;
        assert!(verify_timer_props(&timer, &wrong_interval, &m2, &vendor).is_err());
        let mut extra_trigger = ok_tp;
        extra_trigger
            .timers_monotonic
            .push(("OnBootUSec".into(), 5_000_000, 0));
        assert!(verify_timer_props(&timer, &extra_trigger, &m2, &vendor).is_err());
    }

    #[test]
    fn persistent_timer_defaults_match_systemd_263() {
        let vendor = VendorUnitsIndex {
            schema: 1,
            vendor_unit_names: BTreeSet::from(["timers.target".into()]),
            allowed_vendor_edges: BTreeSet::from(["timers.target".into()]),
            vendor_aliases: BTreeMap::new(),
            generator_allowlist: loam_core::vendor_units::GeneratorAllowlist::default(),
        };
        let mut timer = non_service_unit("m2-bundle.timer", ManagedUnitKind::Timer);
        timer.timer_on_calendar = Some("*-*-* *:*:00/1".into());
        timer.timer_persistent = true;
        timer.wanted_by = vec!["timers.target".into()];
        let manifest = UnitsManifest {
            schema: 1,
            units: vec![timer],
            masks: Vec::new(),
        };
        let graph = build_expected_effective_edges(&manifest, &vendor, None);
        let edges = &graph["m2-bundle.timer"];
        assert!(edges.after.contains("-.mount"));
        assert!(edges.after.contains("sysinit.target"));
        assert!(edges.after.contains("time-set.target"));
        assert!(edges.after.contains("time-sync.target"));
        assert!(!edges.after.contains("local-fs.target"));
    }
}
