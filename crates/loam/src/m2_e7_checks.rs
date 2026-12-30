//! Host-side `M2-E7a` compiler/validator guard suite against the real
//! `fixtures/vendor-units.lock.toml` baseline, positive controls, and exact
//! diagnostic assertions (`S15`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use loam_core::units_manifest::{
    ManagedRestartPolicy, ManagedServiceType, ManagedUnitEntry, ManagedUnitExec, ManagedUnitKind,
    UNITS_MANIFEST_SCHEMA, UnitsManifest, validate_units_manifest,
};
use loam_core::vendor_units::{VendorUnitsBaseline, VendorUnitsIndex};

use crate::ir::{
    Contribution, EtcFileSpec, OwnedResource, ResourceBody, ResourceId, RestartPolicy, UnitExec,
    UnitKind, UnitRelations, UnitSpec,
};
use crate::linker::{decode_and_declare_in_dir, link_contributions, manifest_fixture_dir};
use crate::m2_suite::M2CaseOutcome;
use crate::render::render_config;

/// Shared expected rejection substrings for ALL 12 `M2-E7a` invalid unit
/// fixtures, enforced BOTH on host validation AND on the live KVM
/// `/usr/lib/systemd/system-generators/loam-generator` stderr (`S15`).
pub(crate) const E7A_EXPECTED_ERRS: &[(&str, &str)] = &[
    ("reserved_name", "reserved recovery prefix"),
    ("reserved_mask", "reserved recovery unit prefix"),
    ("shadow_dbus", "collides with vendor unit namespace"),
    ("reserved_alias", "reserved recovery prefix"),
    ("before_reserved", "reserved recovery prefix"),
    ("shadow_basic_target", "collides with vendor unit namespace"),
    ("indirect_vendor_wants", "unreviewed vendor enablement"),
    ("var_run_loam_socket", "/run/loam"),
    ("rd_loam_tx", "RuntimeDirectory"),
    ("rd_colon_loam_tx", "RuntimeDirectory"),
    ("rd_space_loam_tx", "RuntimeDirectory"),
    ("rd_specifier", "RuntimeDirectory"),
];

pub(crate) fn verify_m2_e7a_compiler_and_generator_guards(
    manifest_path: &Path,
) -> Result<M2CaseOutcome> {
    let fixture_dir = manifest_fixture_dir(manifest_path);
    let baseline_raw = fs::read_to_string(fixture_dir.join("vendor-units.lock.toml"))?;
    let baseline: VendorUnitsBaseline = toml::from_str(&baseline_raw)?;
    baseline.validate()?;
    let real_vendor = baseline.to_index()?;

    let mut checks = collect_e7a_unit_manifest_guards(&real_vendor);
    checks.extend(collect_e7a_compiler_guards(manifest_path)?);
    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !*ok)
        .map(|(n, _)| *n)
        .collect();
    Ok(M2CaseOutcome {
        criterion: "M2-E7".into(),
        id: "m2-e7a-host-compiler-and-real-vendor-guards".into(),
        passed: failed.is_empty(),
        detail: format!(
            "{}/{} checks passed; failed={failed:?}",
            checks.len() - failed.len(),
            checks.len()
        ),
    })
}

fn mk_guard_svc(name: &str) -> ManagedUnitEntry {
    ManagedUnitEntry {
        name: name.into(),
        kind: ManagedUnitKind::Service,
        description: "guard-test".into(),
        service_type: Some(ManagedServiceType::Simple),
        restart_policy: ManagedRestartPolicy::RestartOnChange,
        inert: false,
        exec: Some(ManagedUnitExec::Static {
            binary: "/usr/bin/true".into(),
            args: Vec::new(),
        }),
        exec_stop: None,
        user: None,
        runtime_directory: None,
        environment: BTreeMap::new(),
        timeout_stop_secs: Some(5),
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

fn check_e7a_valid_unit_control(vendor: &VendorUnitsIndex) -> bool {
    let mut valid_svc = mk_guard_svc("e7a-valid.service");
    valid_svc.runtime_directory = Some("e7a-valid".into());
    let mut valid_sock = mk_guard_svc("e7a-valid.socket");
    valid_sock.kind = ManagedUnitKind::Socket;
    valid_sock.exec = None;
    valid_sock.service_type = None;
    valid_sock.timeout_stop_secs = None;
    valid_sock.timeout_abort_secs = None;
    valid_sock.wanted_by = vec!["sockets.target".into()];
    valid_sock.socket_listen_stream = Some("/run/e7a-valid/s.sock".into());
    validate_units_manifest(
        &UnitsManifest {
            schema: UNITS_MANIFEST_SCHEMA,
            units: vec![valid_svc, valid_sock],
            masks: vec!["systemd-sysusers.service".into()],
        },
        vendor,
    )
    .is_ok()
}

fn rej_manifest_with(
    vendor: &VendorUnitsIndex,
    units: Vec<ManagedUnitEntry>,
    masks: Vec<String>,
    want_substr: &str,
) -> bool {
    validate_units_manifest(
        &UnitsManifest {
            schema: UNITS_MANIFEST_SCHEMA,
            units,
            masks,
        },
        vendor,
    )
    .err()
    .is_some_and(|e| format!("{e:#}").contains(want_substr))
}

fn collect_e7a_unit_manifest_guards(vendor: &VendorUnitsIndex) -> Vec<(&'static str, bool)> {
    let ctrl_ok = check_e7a_valid_unit_control(vendor);

    let mut checks = vec![
        ("positive_valid_control", ctrl_ok),
        (
            "reserved_name",
            rej_manifest_with(
                vendor,
                vec![mk_guard_svc("loam-revert@x.service")],
                Vec::new(),
                "reserved recovery prefix",
            ),
        ),
        (
            "reserved_mask",
            rej_manifest_with(
                vendor,
                Vec::new(),
                vec!["loam-revert@.service".into()],
                "targets reserved recovery unit prefix",
            ),
        ),
        (
            "unknown_vendor_mask_distinct",
            rej_manifest_with(
                vendor,
                Vec::new(),
                vec!["nonexistent-vendor.service".into()],
                "does not name a reviewed vendor unit",
            ),
        ),
        (
            "shadow_dbus",
            rej_manifest_with(
                vendor,
                vec![mk_guard_svc("dbus.service")],
                Vec::new(),
                "collides with vendor unit namespace",
            ),
        ),
    ];

    let mut u = mk_guard_svc("ok.service");
    u.aliases.push("loam-boot-verify.service".into());
    checks.push((
        "reserved_alias",
        rej_manifest_with(vendor, vec![u], Vec::new(), "reserved recovery prefix"),
    ));

    let mut u = mk_guard_svc("ok.service");
    u.before.push("loam-revert@x.service".into());
    checks.push((
        "before_reserved",
        rej_manifest_with(vendor, vec![u], Vec::new(), "reserved recovery prefix"),
    ));

    let mut u = mk_guard_svc("basic.target");
    u.kind = ManagedUnitKind::Target;
    checks.push((
        "shadow_basic_target",
        rej_manifest_with(
            vendor,
            vec![u],
            Vec::new(),
            "collides with vendor unit namespace",
        ),
    ));

    let mut u = mk_guard_svc("ok.service");
    u.wants.push("systemd-networkd.service".into());
    checks.push((
        "indirect_vendor_wants",
        rej_manifest_with(vendor, vec![u], Vec::new(), "unreviewed vendor enablement"),
    ));

    let mut s = mk_guard_svc("ok.socket");
    s.kind = ManagedUnitKind::Socket;
    s.socket_listen_stream = Some("/var/run/loam/tx/s".into());
    checks.push((
        "var_run_loam_socket",
        rej_manifest_with(vendor, vec![s], Vec::new(), "/run/loam"),
    ));

    for (label, rd) in [
        ("rd_loam_tx", "loam/tx"),
        ("rd_colon_loam_tx", "ok:loam/tx"),
        ("rd_space_loam_tx", "ok loam/tx"),
        ("rd_specifier", "%t/loam"),
    ] {
        let mut u = mk_guard_svc("ok.service");
        u.runtime_directory = Some(rd.into());
        checks.push((
            label,
            rej_manifest_with(vendor, vec![u], Vec::new(), "RuntimeDirectory"),
        ));
    }
    checks
}

fn collect_e7a_compiler_guards(manifest_path: &Path) -> Result<Vec<(&'static str, bool)>> {
    let manifest_src = fs::read_to_string(manifest_path)?;
    let fixture_dir = manifest_fixture_dir(manifest_path);

    // Positive control through real compiler + renderer.
    let (m_ctrl, sm_ctrl, contribs_ctrl) = decode_and_declare_in_dir(
        &manifest_path.display().to_string(),
        &manifest_src,
        &fixture_dir,
    )
    .map_err(|d| anyhow::anyhow!("decode control for e7a: {d:?}"))?;
    let facts_ctrl = crate::ir::HostFacts {
        manifest: &m_ctrl,
        source_map: &sm_ctrl,
        fixture_dir: &fixture_dir,
    };
    let linked_ctrl = link_contributions(&facts_ctrl, contribs_ctrl)
        .map_err(|d| anyhow::anyhow!("link control for e7a: {d:?}"))?;
    let mut checks = vec![(
        "compiler_positive_control",
        render_config(&linked_ctrl).is_ok(),
    )];

    let synth_span = crate::diag::Span {
        file: "e7a".into(),
        line: 1,
        col: 1,
        owner: Some("e7a_neg".into()),
        label: None,
    };

    for (label, bad_path) in [
        ("etc_systemd_system", "/etc/systemd/system/foo.service"),
        ("etc_systemd_gen", "/etc/systemd/system-generators/foo"),
    ] {
        let (m, sm, mut contribs) = decode_and_declare_in_dir(
            &manifest_path.display().to_string(),
            &manifest_src,
            &fixture_dir,
        )
        .map_err(|d| anyhow::anyhow!("decode for e7a: {d:?}"))?;
        let mut c = Contribution::new("e7a_neg");
        c.resources.push(OwnedResource {
            id: ResourceId::EtcFile(bad_path.into()),
            owner: "e7a_neg".into(),
            span: synth_span.clone(),
            body: ResourceBody::EtcFile(EtcFileSpec {
                path: bad_path.into(),
                mode: 0o644,
                content: "bad\n".into(),
                boot_critical: false,
            }),
        });
        contribs.push(c);
        let facts = crate::ir::HostFacts {
            manifest: &m,
            source_map: &sm,
            fixture_dir: &fixture_dir,
        };
        let rejected_specific = link_contributions(&facts, contribs)
            .err()
            .is_some_and(|ds| {
                ds.iter().any(|d| {
                    d.code == "E_OPAQUE_UNIT_BYPASS"
                        && d.message.contains("prohibited /etc/systemd path")
                })
            });
        checks.push((label, rejected_specific));
    }
    checks.extend(collect_e7a_compiler_unit_guards(
        manifest_path,
        &manifest_src,
        &fixture_dir,
        &synth_span,
    )?);
    Ok(checks)
}

type CompilerUnitGuardCase = (&'static str, &'static str, fn(&mut UnitSpec), &'static str);

fn collect_e7a_compiler_unit_guards(
    manifest_path: &Path,
    manifest_src: &str,
    fixture_dir: &Path,
    synth_span: &crate::diag::Span,
) -> Result<Vec<(&'static str, bool)>> {
    let cases: [CompilerUnitGuardCase; 11] = [
        (
            "compiler_unit_reserved_name",
            "loam-revert@x.service",
            |_| {},
            "E_RESERVED_RECOVERY_UNIT",
        ),
        (
            "compiler_unit_shadow_dbus",
            "dbus.service",
            |_| {},
            "E_VENDOR_UNIT_SHADOW",
        ),
        (
            "compiler_unit_shadow_basic_target",
            "basic.target",
            |_| {},
            "E_VENDOR_UNIT_SHADOW",
        ),
        (
            "compiler_unit_reserved_alias",
            "e7a-alias.service",
            |u| u.relations.aliases.push("loam-boot-verify.service".into()),
            "E_RESERVED_RECOVERY_UNIT",
        ),
        (
            "compiler_unit_before_reserved",
            "e7a-before.service",
            |u| u.relations.before.push("loam-revert@x.service".into()),
            "E_RESERVED_RECOVERY_UNIT",
        ),
        (
            "compiler_unit_indirect_vendor_wants",
            "e7a-vwants.service",
            |u| u.relations.wants.push("systemd-networkd.service".into()),
            "E_UNREVIEWED_VENDOR_EDGE",
        ),
        (
            "compiler_unit_var_run_loam_socket",
            "e7a-sock.service",
            |u| u.socket = Some("/var/run/loam/tx/s".into()),
            "E_INVALID_SOCKET",
        ),
        (
            "compiler_unit_rd_loam_tx",
            "e7a-rd1.service",
            |u| u.runtime_directory = Some("loam/tx".into()),
            "E_INVALID_RUNTIME_DIR",
        ),
        (
            "compiler_unit_rd_colon_loam_tx",
            "e7a-rd2.service",
            |u| u.runtime_directory = Some("ok:loam/tx".into()),
            "E_INVALID_RUNTIME_DIR",
        ),
        (
            "compiler_unit_rd_space_loam_tx",
            "e7a-rd3.service",
            |u| u.runtime_directory = Some("ok loam/tx".into()),
            "E_INVALID_RUNTIME_DIR",
        ),
        (
            "compiler_unit_rd_specifier",
            "e7a-rd4.service",
            |u| u.runtime_directory = Some("%t/loam".into()),
            "E_INVALID_RUNTIME_DIR",
        ),
    ];

    let mut checks = Vec::with_capacity(cases.len());
    for case in cases {
        let passed = run_single_compiler_unit_guard(
            manifest_path,
            manifest_src,
            fixture_dir,
            synth_span,
            case,
        )?;
        checks.push((case.0, passed));
    }
    Ok(checks)
}

fn run_single_compiler_unit_guard(
    manifest_path: &Path,
    manifest_src: &str,
    fixture_dir: &Path,
    synth_span: &crate::diag::Span,
    (_label, unit_name, mutate, want_code): CompilerUnitGuardCase,
) -> Result<bool> {
    let (m, sm, mut contribs) = decode_and_declare_in_dir(
        &manifest_path.display().to_string(),
        manifest_src,
        fixture_dir,
    )
    .map_err(|d| anyhow::anyhow!("decode for e7a unit: {d:?}"))?;
    let mut spec = UnitSpec {
        name: unit_name.into(),
        description: "e7a compiler negative".into(),
        kind: UnitKind::Simple,
        restart_policy: RestartPolicy::RestartOnChange,
        exec: UnitExec::Static {
            program: "/usr/bin/true".into(),
            args: Vec::new(),
        },
        timeout_stop_secs: Some(5),
        timeout_abort_secs: Some(5),
        timeout_start_secs: None,
        remain_after_exit: false,
        runtime_directory: None,
        user: None,
        inert: false,
        is_runner: false,
        socket: None,
        message: None,
        relations: Box::new(UnitRelations {
            wanted_by: vec!["multi-user.target".into()],
            ..UnitRelations::default()
        }),
    };
    mutate(&mut spec);
    let mut c = Contribution::new("e7a_neg");
    c.resources.push(OwnedResource {
        id: ResourceId::Unit(unit_name.into()),
        owner: "e7a_neg".into(),
        span: synth_span.clone(),
        body: ResourceBody::Unit(spec),
    });
    contribs.push(c);
    let facts = crate::ir::HostFacts {
        manifest: &m,
        source_map: &sm,
        fixture_dir,
    };
    Ok(link_contributions(&facts, contribs)
        .err()
        .is_some_and(|ds| ds.iter().any(|d| d.code == want_code)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn e7a_compiler_and_vendor_guards_pass() {
        let manifest =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/m1-host.toml");
        let e7a = verify_m2_e7a_compiler_and_generator_guards(&manifest).unwrap();
        assert!(e7a.passed, "E7a failed: {}", e7a.detail);
    }
}
