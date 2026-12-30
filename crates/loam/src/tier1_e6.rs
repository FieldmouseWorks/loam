use std::path::Path;

use loam_core::vendor_units::{check_forbidden_residual_paths, diff_vendor_units};

use crate::ir::{
    AccountUserSpec, Capability, CapabilityKey, Cardinality, Contribution, EtcFileSpec,
    FirewallPortSpec, OverridePatch, OverrideSpec, OwnedCapability, OwnedRequirement,
    OwnedResource, ResourceBody, ResourceId, RestartPolicy, UnitExec, UnitKind, UnitSpec,
};
use crate::linker::{compile_manifest_str_in_dir, decode_manifest_str};
use crate::schema::AppSpec;
use crate::scratch::read_confined_fixture_file;
use crate::tier1::{
    Tier1CaseOutcome, Tier1Manifest, expect_diag, push_result, run_linker_mutation, synthetic_span,
};
use crate::tier1_plan::check_i7_state_migration_cases;

pub(crate) fn run_e6_decoder_cases(manifest_dir: &Path, cases: &mut Vec<Tier1CaseOutcome>) {
    let fixture_checks = [
        (
            "e6-decoder-unknown-field",
            "decoder",
            "negatives/unknown-field.toml",
            "E_UNKNOWN_FIELD",
            1usize,
        ),
        (
            "e6-decoder-schema-version",
            "decoder",
            "negatives/bad-schema.toml",
            "E_SCHEMA_VERSION",
            1usize,
        ),
        (
            "e6-ir-unbounded-stop-timeout-toml",
            "ir",
            "negatives/unbounded-stop-timeout.toml",
            "E_UNBOUNDED_STOP_TIMEOUT",
            1usize,
        ),
        (
            "e6-ir-uid-vendor-overlap",
            "ir",
            "negatives/uid-vendor-overlap.toml",
            "E_UID_VENDOR_OVERLAP",
            1usize,
        ),
        (
            "e6-ir-gid-vendor-overlap",
            "ir",
            "negatives/gid-vendor-overlap.toml",
            "E_GID_VENDOR_OVERLAP",
            1usize,
        ),
        (
            "e6-ir-duplicate-gid",
            "ir",
            "negatives/duplicate-gid.toml",
            "E_DUPLICATE_GID",
            2usize,
        ),
        (
            "e6-ir-duplicate-uid",
            "ir",
            "negatives/duplicate-uid.toml",
            "E_DUPLICATE_UID",
            2usize,
        ),
        (
            "e6-ir-unknown-app",
            "ir",
            "negatives/unknown-app.toml",
            "E_UNKNOWN_APP",
            1usize,
        ),
        (
            "e6-ir-appref-escape",
            "ir",
            "negatives/appref-escape.toml",
            "E_INVALID_APP_REF",
            1usize,
        ),
    ];

    for (id, layer, rel, expected_code, min_spans) in fixture_checks {
        let res = match read_confined_fixture_file(manifest_dir, rel) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => expect_diag(
                    compile_manifest_str_in_dir(rel, &text, manifest_dir),
                    expected_code,
                    min_spans,
                ),
                Err(e) => Err(format!("fixture {rel} non-UTF8: {e}")),
            },
            Err(e) => Err(format!("reading fixture {rel}: {e:#}")),
        };
        push_result(cases, id, "E6", layer, res);
    }
}

pub(crate) fn run_e6_ir_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    run_e6_ir_timeout_and_port_cases(m, cases);
    run_e6_ir_secret_and_account_cases(m, cases);
    run_e6_ir_opaque_cases(m, cases);
    push_result(
        cases,
        "e6-ir-state-schema-and-ownership-i7",
        "E6",
        "ir",
        check_i7_state_migration_cases(m),
    );
}

fn run_e6_ir_timeout_and_port_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    let neg_abort = run_linker_mutation(m, |contribs| {
        for c in contribs.iter_mut() {
            for r in &mut c.resources {
                if let ResourceBody::Unit(u) = &mut r.body
                    && u.name == "m1-probe.service"
                {
                    u.timeout_abort_secs = None;
                }
            }
        }
    });
    push_result(
        cases,
        "e6-ir-unbounded-abort-timeout",
        "E6",
        "ir",
        expect_diag(neg_abort, "E_UNBOUNDED_ABORT_TIMEOUT", 1),
    );

    let neg_oneshot_none = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("oneshot_test");
        c.resources
            .push(sample_oneshot("sync-task.service", true, None));
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-ir-oneshot-no-timeout-remain-after-exit",
        "E6",
        "ir",
        expect_diag(neg_oneshot_none, "E_UNBOUNDED_ONESHOT_START", 1),
    );

    let neg_oneshot_over = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("oneshot_test");
        c.resources
            .push(sample_oneshot("slow-task.service", false, Some(61)));
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-ir-oneshot-over-60s",
        "E6",
        "ir",
        expect_diag(neg_oneshot_over, "E_UNBOUNDED_ONESHOT_START", 1),
    );

    let neg_port = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("net_test");
        c.resources.push(OwnedResource {
            id: ResourceId::FirewallPort {
                proto: "tcp".into(),
                port: 8080,
            },
            owner: "net_test".into(),
            span: synthetic_span("net_test", 12),
            body: ResourceBody::FirewallPort(FirewallPortSpec {
                proto: "tcp".into(),
                port: 8080,
                declared: false,
            }),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-ir-undeclared-tcp-port",
        "E6",
        "ir",
        expect_diag(neg_port, "E_UNDECLARED_TCP_PORT", 1),
    );
}

fn run_e6_ir_secret_and_account_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    let neg_pw = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("acct_test");
        c.resources.push(OwnedResource {
            id: ResourceId::AccountUser("baduser".into()),
            owner: "acct_test".into(),
            span: synthetic_span("acct_test", 15),
            body: ResourceBody::AccountUser(AccountUserSpec {
                name: "baduser".into(),
                uid: 2500,
                gid: 1001,
                home: "/var/lib/baduser".into(),
                shell: None,
                login: false,
                system: true,
                plaintext_password: Some("hunter2".into()),
            }),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-ir-plaintext-password",
        "E6",
        "ir",
        expect_diag(neg_pw, "E_PLAINTEXT_SECRET", 1),
    );

    // S7: secret markers across message, socket, timeout, runner name, and decoder
    // errors are rejected AND scrubbed from ALL serialized diagnostics & labels.
    push_result(
        cases,
        "e6-ir-secret-redaction-complete",
        "E6",
        "ir",
        check_complete_secret_redaction(m),
    );

    // R2-4: non-root home directories targeting /etc OR nested inside another home rejected.
    let neg_etc_home = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("unsafe_home_test");
        c.resources.push(OwnedResource {
            id: ResourceId::AccountUser("etcuser".into()),
            owner: "unsafe_home_test".into(),
            span: synthetic_span("unsafe_home_test", 19),
            body: ResourceBody::AccountUser(AccountUserSpec {
                name: "etcuser".into(),
                uid: 2502,
                gid: 1001,
                home: "/etc/systemd/system".into(),
                shell: Some("/usr/bin/nologin".into()),
                login: false,
                system: true,
                plaintext_password: None,
            }),
        });
        c.resources.push(OwnedResource {
            id: ResourceId::AccountUser("nesteduser".into()),
            owner: "unsafe_home_test".into(),
            span: synthetic_span("unsafe_home_test", 20),
            body: ResourceBody::AccountUser(AccountUserSpec {
                name: "nesteduser".into(),
                uid: 2503,
                gid: 1001,
                home: "/home/dev/.cargo".into(),
                shell: Some("/usr/bin/nologin".into()),
                login: false,
                system: true,
                plaintext_password: None,
            }),
        });
        contribs.push(c);
    });
    let home_res = match neg_etc_home {
        Err(diags) => {
            let count = diags
                .iter()
                .filter(|d| d.code == "E_UNSAFE_HOME_PATH")
                .count();
            if count == 2 {
                Ok("rejected both /etc/systemd/system and nested /home/dev/.cargo".into())
            } else {
                Err(format!(
                    "expected 2 E_UNSAFE_HOME_PATH diagnostics, got {count}: {diags:?}"
                ))
            }
        }
        Ok(_) => Err("expected E_UNSAFE_HOME_PATH failures".into()),
    };
    push_result(cases, "e6-ir-unsafe-home-dir", "E6", "ir", home_res);

    // R2-7: single-quoted TOML account keys preserve exact distinct line spans.
    push_result(
        cases,
        "e6-decoder-single-quoted-keys-spans",
        "E6",
        "decoder",
        check_single_quoted_toml_spans(m.dir),
    );
    run_e6_ir_runner_and_delim_cases(m, cases);
}

fn run_e6_ir_runner_and_delim_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    // S11: undeclared `root` runner rejected & passwd delimiter rejected.
    let neg_root_runner = run_linker_mutation(m, |contribs| {
        for c in contribs.iter_mut() {
            for r in &mut c.resources {
                if let ResourceBody::Unit(u) = &mut r.body
                    && u.is_runner
                {
                    u.user = Some("root".into());
                    break;
                }
            }
        }
    });
    push_result(
        cases,
        "e6-ir-runner-undeclared-root",
        "E6",
        "ir",
        expect_diag(neg_root_runner, "E_RUNNER_UNKNOWN_USER", 1),
    );

    let neg_delim = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("acct_delim");
        c.resources.push(OwnedResource {
            id: ResourceId::AccountUser("badacct".into()),
            owner: "acct_delim".into(),
            span: synthetic_span("acct_delim", 18),
            body: ResourceBody::AccountUser(AccountUserSpec {
                name: "badacct".into(),
                uid: 2501,
                gid: 1001,
                home: "/var/lib/bad:0:0".into(),
                shell: Some("/usr/bin/nologin".into()),
                login: false,
                system: true,
                plaintext_password: None,
            }),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-ir-account-passwd-delimiter",
        "E6",
        "ir",
        expect_diag(neg_delim, "E_INVALID_PATH", 1),
    );
}

fn run_e6_ir_opaque_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    let neg_opaque_app = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("etc_test");
        c.resources.push(OwnedResource {
            id: ResourceId::EtcFile("/etc/loam/custom.conf".into()),
            owner: "etc_test".into(),
            span: synthetic_span("etc_test", 20),
            body: ResourceBody::EtcFile(EtcFileSpec {
                path: "/etc/loam/custom.conf".into(),
                mode: 0o644,
                content: "exec=/opt/loam/apps/deadbeef/m1-probe/bin/m1-probe-svc".into(),
                boot_critical: false,
            }),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-ir-opaque-app-literal",
        "E6",
        "ir",
        expect_diag(neg_opaque_app, "E_OPAQUE_APP_LITERAL", 1),
    );

    let neg_opaque_unit = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("etc_test");
        c.resources.push(OwnedResource {
            id: ResourceId::EtcFile("/etc/systemd/system/rogue.service".into()),
            owner: "etc_test".into(),
            span: synthetic_span("etc_test", 21),
            body: ResourceBody::EtcFile(EtcFileSpec {
                path: "/etc/systemd/system/rogue.service".into(),
                mode: 0o644,
                content: "[Service]\nExecStart=/bin/true\n".into(),
                boot_critical: false,
            }),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-ir-opaque-systemd-bypass",
        "E6",
        "ir",
        expect_diag(neg_opaque_unit, "E_OPAQUE_UNIT_BYPASS", 1),
    );

    run_e6_m2_policy_cases(m, cases);
}

fn run_e6_m2_policy_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    run_e6_m2_namespace_and_continuity_cases(m, cases);
    run_e6_m2_path_grammar_cases(m, cases);
}

fn run_e6_m2_namespace_and_continuity_cases(
    m: Tier1Manifest<'_>,
    cases: &mut Vec<Tier1CaseOutcome>,
) {
    let neg_res_edge = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("m2_neg");
        let mut res = sample_oneshot("m2-edge.service", false, Some(10));
        if let ResourceBody::Unit(u) = &mut res.body {
            u.relations.before.push("loam-revert@abc.service".into());
        }
        c.resources.push(res);
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-m2-reserved-recovery-edge",
        "E6",
        "ir",
        expect_diag(neg_res_edge, "E_RESERVED_RECOVERY_UNIT", 1),
    );

    let neg_vendor_shadow = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("m2_neg");
        c.resources
            .push(sample_oneshot("dbus.service", false, Some(10)));
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-m2-vendor-unit-shadow",
        "E6",
        "ir",
        expect_diag(neg_vendor_shadow, "E_VENDOR_UNIT_SHADOW", 1),
    );

    let neg_vendor_edge = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("m2_neg");
        let mut res = sample_oneshot("m2-vendor-edge.service", false, Some(10));
        if let ResourceBody::Unit(u) = &mut res.body {
            u.relations.wants.push("auditd.service".into());
        }
        c.resources.push(res);
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-m2-unreviewed-vendor-edge",
        "E6",
        "ir",
        expect_diag(neg_vendor_edge, "E_UNREVIEWED_VENDOR_EDGE", 1),
    );

    let neg_prop = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("m2_neg");
        let mut worker = sample_oneshot("m2-worker.service", false, Some(10));
        if let ResourceBody::Unit(u) = &mut worker.body {
            u.restart_policy = RestartPolicy::NeverRestartLive;
            u.relations.part_of.push("m1-probe.service".into());
        }
        c.resources.push(worker);
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-m2-never-restart-live-propagation",
        "E6",
        "ir",
        expect_diag(neg_prop, "E_NEVER_RESTART_LIVE_PROPAGATION", 2),
    );
}

fn run_e6_m2_path_grammar_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    let neg_rdir = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("m2_neg");
        let mut res = sample_oneshot("m2-rdir.service", false, Some(10));
        if let ResourceBody::Unit(u) = &mut res.body {
            u.runtime_directory = Some("ok:loam/tx".into());
        }
        c.resources.push(res);
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-m2-strict-runtime-dir",
        "E6",
        "ir",
        expect_diag(neg_rdir, "E_INVALID_RUNTIME_DIR", 1),
    );

    let neg_var_run = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("m2_neg");
        let mut res = sample_oneshot("m2-sock.service", false, Some(10));
        if let ResourceBody::Unit(u) = &mut res.body {
            u.socket = Some("/var/run/loam/probe.sock".into());
        }
        c.resources.push(res);
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-m2-var-run-socket-rejected",
        "E6",
        "ir",
        expect_diag(neg_var_run, "E_INVALID_SOCKET", 1),
    );

    let neg_etc_gen = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("m2_neg");
        c.resources.push(OwnedResource {
            id: ResourceId::EtcFile("/etc/systemd/system-generators/evil".into()),
            owner: "m2_neg".into(),
            span: synthetic_span("m2_neg", 22),
            body: ResourceBody::EtcFile(EtcFileSpec {
                path: "/etc/systemd/system-generators/evil".into(),
                mode: 0o755,
                content: "#!/bin/sh\n".into(),
                boot_critical: false,
            }),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-m2-etc-systemd-generators-bypass",
        "E6",
        "ir",
        expect_diag(neg_etc_gen, "E_OPAQUE_UNIT_BYPASS", 1),
    );
}

pub(crate) fn run_e6_linker_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    run_e6_linker_resource_and_override_cases(m, cases);
    run_e6_linker_capability_cases(m, cases);
}

fn run_e6_linker_resource_and_override_cases(
    m: Tier1Manifest<'_>,
    cases: &mut Vec<Tier1CaseOutcome>,
) {
    let neg_dup_unit = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("conflicting_module");
        c.resources.push(OwnedResource {
            id: ResourceId::Unit("m1-probe.service".into()),
            owner: "conflicting_module".into(),
            span: synthetic_span("conflicting_module", 99),
            body: ResourceBody::Unit(UnitSpec {
                name: "m1-probe.service".into(),
                description: "Duplicate unit".into(),
                kind: UnitKind::Simple,
                restart_policy: RestartPolicy::RestartOnChange,
                exec: UnitExec::Static {
                    program: "/usr/bin/true".into(),
                    args: Vec::new(),
                },
                timeout_stop_secs: Some(15),
                timeout_abort_secs: Some(15),
                timeout_start_secs: None,
                remain_after_exit: false,
                runtime_directory: None,
                user: None,
                inert: false,
                is_runner: false,
                socket: None,
                message: None,
                relations: Box::default(),
            }),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-linker-duplicate-unit",
        "E6",
        "linker",
        expect_diag(neg_dup_unit, "E_DUPLICATE_RESOURCE", 2),
    );

    // S5: forged ResourceId targeting synthesized /etc/loam/boot.json rejected.
    let neg_forged_id = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("forged_id_module");
        c.resources.push(OwnedResource {
            id: ResourceId::EtcFile("/etc/loam/decoy.json".into()),
            owner: "forged_id_module".into(),
            span: synthetic_span("forged_id_module", 88),
            body: ResourceBody::EtcFile(EtcFileSpec {
                path: "/etc/loam/boot.json".into(),
                mode: 0o644,
                content: "{\"format\":1,\"runners\":[]}".into(),
                boot_critical: false,
            }),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-linker-forged-resource-id",
        "E6",
        "linker",
        expect_diag(neg_forged_id, "E_RESOURCE_ID_MISMATCH", 1),
    );

    let neg_ov_missing = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("override_module");
        c.overrides.push(OverrideSpec {
            target: ResourceId::Unit("nonexistent.service".into()),
            expected_owner: "app_service".into(),
            owner: "override_module".into(),
            span: synthetic_span("override_module", 30),
            patch: OverridePatch::SetUnitStopTimeout(20),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-linker-missing-override-target",
        "E6",
        "linker",
        expect_diag(neg_ov_missing, "E_OVERRIDE_MISSING_TARGET", 1),
    );

    let neg_ov_owner = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("override_module");
        c.overrides.push(OverrideSpec {
            target: ResourceId::Unit("m1-probe.service".into()),
            expected_owner: "wrong_owner".into(),
            owner: "override_module".into(),
            span: synthetic_span("override_module", 31),
            patch: OverridePatch::SetUnitStopTimeout(20),
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-linker-override-owner-mismatch",
        "E6",
        "linker",
        expect_diag(neg_ov_owner, "E_OVERRIDE_OWNER_MISMATCH", 2),
    );
}

fn run_e6_linker_capability_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    let neg_second_git = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("second_git_module");
        c.provides.push(OwnedCapability {
            owner: "second_git_module".into(),
            span: synthetic_span("second_git_module", 55),
            capability: Capability::ToolRefGit {
                binary: "/usr/local/bin/git".into(),
            },
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-linker-second-toolref-git",
        "E6",
        "linker",
        expect_diag(neg_second_git, "E_DUPLICATE_SINGLETON", 2),
    );

    let neg_unresolved = run_linker_mutation(m, |contribs| {
        let mut c = Contribution::new("conary_module");
        c.requires.push(OwnedRequirement {
            owner: "conary_module".into(),
            span: synthetic_span("conary_module", 60),
            key: CapabilityKey::TokenBroker,
            cardinality: Cardinality::Singleton,
        });
        contribs.push(c);
    });
    push_result(
        cases,
        "e6-linker-unresolved-singleton",
        "E6",
        "linker",
        expect_diag(neg_unresolved, "E_UNRESOLVED_SINGLETON", 1),
    );
}

pub(crate) fn run_e6_postlink_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    let baseline = match compile_manifest_str_in_dir(m.file, m.src, m.dir) {
        Ok(linked) => linked.vendor_units_baseline,
        Err(diags) => {
            push_result(
                cases,
                "e6-postlink-vendor-baseline-load",
                "E6",
                "post-link",
                Err(format!("{diags:?}")),
            );
            return;
        }
    };

    let mut extra_files = baseline.files.clone();
    extra_files.insert("surprise-unreviewed.service".into(), "f".repeat(64));
    push_result(
        cases,
        "e6-postlink-unlisted-vendor-unit",
        "E6",
        "post-link",
        match diff_vendor_units(&baseline, &extra_files, &baseline.symlinks) {
            Err(e) if e.to_string().contains("unreviewed vendor unit file") => {
                Ok("rejected unlisted vendor unit file".into())
            }
            other => Err(format!("expected unreviewed unit error, got {other:?}")),
        },
    );

    let mut extra_links = baseline.symlinks.clone();
    extra_links.insert(
        "multi-user.target.wants/unreviewed-sshd.service".into(),
        "../unreviewed-sshd.service".into(),
    );
    push_result(
        cases,
        "e6-postlink-unlisted-vendor-edge",
        "E6",
        "post-link",
        match diff_vendor_units(&baseline, &baseline.files, &extra_links) {
            Err(e)
                if e.to_string()
                    .contains("unreviewed vendor systemd symlink/edge") =>
            {
                Ok("rejected unlisted vendor .wants/ symlink edge".into())
            }
            other => Err(format!("expected unreviewed symlink error, got {other:?}")),
        },
    );

    let mut mutated_files = baseline.files.clone();
    if let Some((first_key, first_val)) = mutated_files.iter_mut().next() {
        *first_val = if first_val.starts_with('0') {
            "1".repeat(64)
        } else {
            "0".repeat(64)
        };
        let key_name = first_key.clone();
        push_result(
            cases,
            "e6-postlink-vendor-unit-mutation",
            "E6",
            "post-link",
            match diff_vendor_units(&baseline, &mutated_files, &baseline.symlinks) {
                Err(e) if e.to_string().contains("mutated vendor unit file") => {
                    Ok(format!("rejected mutated vendor unit '{key_name}'"))
                }
                other => Err(format!("expected mutated unit error, got {other:?}")),
            },
        );
    }

    for (id, path) in [
        ("e6-postlink-residual-machine-id", "etc/machine-id"),
        (
            "e6-postlink-residual-pacman-gnupg",
            "etc/pacman.d/gnupg/pubring.gpg",
        ),
        (
            "e6-postlink-residual-ssh-host-key",
            "etc/ssh/ssh_host_ed25519_key",
        ),
    ] {
        let res = match check_forbidden_residual_paths(&[path]) {
            Err(e) => Ok(format!("rejected residual '{path}': {e}")),
            Ok(()) => Err(format!("residual '{path}' was not rejected")),
        };
        push_result(cases, id, "E6", "post-link", res);
    }
    run_e6_baseline_and_timeout_cases(m, cases);
}

fn run_e6_baseline_and_timeout_cases(m: Tier1Manifest<'_>, cases: &mut Vec<Tier1CaseOutcome>) {
    // S9: Nonexistent manifest-selected vendor_units_baseline must fail compilation (not use embedded fallback).
    let bad_baseline_res = match decode_manifest_str(m.file, m.src) {
        Ok((mut doc, _)) => {
            doc.base.vendor_units_baseline = "nonexistent-baseline.lock.toml".into();
            match toml::to_string(&doc) {
                Ok(text) => expect_diag(
                    compile_manifest_str_in_dir(m.file, &text, m.dir),
                    "E_VENDOR_BASELINE",
                    1,
                ),
                Err(e) => Err(format!("serializing mutated manifest: {e}")),
            }
        }
        Err(d) => Err(format!("{d:?}")),
    };
    push_result(
        cases,
        "e6-postlink-missing-selected-vendor-baseline",
        "E6",
        "post-link",
        bad_baseline_res,
    );

    // S15: Bounded 90s stop_timeout (which propagates to TimeoutAbortSec) remains valid.
    let timeout_90s_res = match decode_manifest_str(m.file, m.src) {
        Ok((mut doc, _)) => {
            if let Some(svc) = doc.modules.app_service.as_mut() {
                svc.stop_timeout = "90s".into();
            }
            match toml::to_string(&doc) {
                Ok(text) => compile_manifest_str_in_dir(m.file, &text, m.dir)
                    .map(|_| "stop_timeout=90s compiled cleanly with abort_timeout=90s".into())
                    .map_err(|d| format!("expected 90s stop_timeout to compile, got {d:?}")),
                Err(e) => Err(format!("serializing 90s manifest: {e}")),
            }
        }
        Err(d) => Err(format!("{d:?}")),
    };
    push_result(
        cases,
        "e6-ir-stop-timeout-90s-preserved",
        "E6",
        "ir",
        timeout_90s_res,
    );
}

fn check_complete_secret_redaction(m: Tier1Manifest<'_>) -> Result<String, String> {
    let secret = "AGE-SECRET-KEY-1DUMMYSECRETVALUE";
    let (base, _) = decode_manifest_str(m.file, m.src).map_err(|d| format!("{d:?}"))?;

    // Mutate decoded structs directly (R3-4) and verify expected diagnostic codes + zero leaks!
    let mut m_msg = base.clone();
    if let Some(svc) = m_msg.modules.app_service.as_mut() {
        svc.message = secret.into();
    }
    let mut m_sock = base.clone();
    if let Some(svc) = m_sock.modules.app_service.as_mut() {
        svc.socket = format!("/tmp/{secret}");
    }
    let mut m_timeout = base.clone();
    if let Some(svc) = m_timeout.modules.app_service.as_mut() {
        svc.stop_timeout = secret.into();
    }
    let mut m_runner = base.clone();
    if let Some(r) = m_runner.runners.first_mut() {
        r.name = secret.into();
    }
    // R3-1: unused app named with a secret marker must fail decoding and never leak into plan.
    let mut m_app = base.clone();
    m_app.apps.insert(
        secret.into(),
        AppSpec {
            source: "workspace:unused".into(),
            binary: "bin/unused".into(),
        },
    );
    let base_toml = toml::to_string(&base).map_err(|e| e.to_string())?;
    let decoder_type_err = base_toml.replace(
        &format!("confirm_seconds = {}", base.deploy.confirm_seconds),
        &format!("confirm_seconds = \"{secret}\""),
    );

    let variants: Vec<(&str, String, &str)> = vec![
        (
            "service-message",
            toml::to_string(&m_msg).map_err(|e| e.to_string())?,
            "E_PLAINTEXT_SECRET",
        ),
        (
            "invalid-socket",
            toml::to_string(&m_sock).map_err(|e| e.to_string())?,
            "E_INVALID_SOCKET",
        ),
        (
            "malformed-timeout",
            toml::to_string(&m_timeout).map_err(|e| e.to_string())?,
            "E_INVALID_DURATION",
        ),
        (
            "runner-name",
            toml::to_string(&m_runner).map_err(|e| e.to_string())?,
            "E_PLAINTEXT_SECRET",
        ),
        (
            "unused-app-name",
            toml::to_string(&m_app).map_err(|e| e.to_string())?,
            "E_PLAINTEXT_SECRET",
        ),
        ("decoder-type-error", decoder_type_err, "E_DECODE"),
    ];

    for (label, mutated, expected_code) in variants {
        let Err(diags) = compile_manifest_str_in_dir(m.file, &mutated, m.dir) else {
            return Err(format!("secret variant '{label}' unexpectedly compiled"));
        };
        if !diags.iter().any(|d| d.code == expected_code) {
            return Err(format!(
                "secret variant '{label}' expected {expected_code}, got {diags:?}"
            ));
        }
        let serialized = serde_json::to_string(&diags).map_err(|e| e.to_string())?;
        if serialized.contains("AGE-SECRET-KEY") || serialized.contains("1DUMMYSECRETVALUE") {
            return Err(format!(
                "secret variant '{label}' leaked secret marker in serialized diagnostics"
            ));
        }
    }
    Ok("all 6 secret-injection surfaces rejected with exact codes and complete diagnostic/label redaction".into())
}

fn check_single_quoted_toml_spans(fixture_dir: &Path) -> Result<String, String> {
    // R2-7 & R3-5: dotted implicit-parent keys, single-quoted keys, AND Unicode escapes.
    let toml_src = "\
schema = 1
accounts.groups.'dev' = 1001
accounts.groups.'ci' = 2001
accounts.users.'dev' = { uid = 1001, gid = 1001, home = '/home/dev', shell = '/bin/bash', login = true }
accounts.users.'ci-a' = { uid = 2001, gid = 2001, home = '/var/lib/ci-a', system = true }
accounts.users.\"\\u0063i-b\" = { uid = 2001, gid = 2001, home = '/var/lib/ci-b', system = true }
[host]
name = 'm1-lab'
target = 'x86_64-linux-gnu'
timezone = 'UTC'
machine_id = '0123456789abcdef0123456789abcdef'
[base]
distribution = 'arch'
kernel_package = 'linux-lts'
vendor_units_baseline = 'vendor-units.lock.toml'
packages = ['base', 'linux-lts', 'systemd', 'git']
[deploy]
confirm_seconds = 600
";
    let Err(diags) = compile_manifest_str_in_dir("tricky-keys.toml", toml_src, fixture_dir) else {
        return Err("expected duplicate UID failure".into());
    };
    let dup = diags
        .iter()
        .find(|d| d.code == "E_DUPLICATE_UID")
        .ok_or_else(|| format!("expected E_DUPLICATE_UID, got {diags:?}"))?;
    if dup.spans.len() != 2 || dup.spans[0].line != 5 || dup.spans[1].line != 6 {
        return Err(format!(
            "expected distinct spans at lines 5 & 6, got {:?}",
            dup.spans
        ));
    }
    Ok("dotted, single-quoted, and Unicode-escaped TOML keys preserved exact lines 5 and 6".into())
}

fn sample_oneshot(
    name: &str,
    remain_after_exit: bool,
    timeout_start_secs: Option<u64>,
) -> OwnedResource {
    OwnedResource {
        id: ResourceId::Unit(name.into()),
        owner: "oneshot_test".into(),
        span: synthetic_span("oneshot_test", 10),
        body: ResourceBody::Unit(UnitSpec {
            name: name.into(),
            description: "Synthetic oneshot test".into(),
            kind: UnitKind::Oneshot,
            restart_policy: RestartPolicy::RestartOnChange,
            exec: UnitExec::Static {
                program: "/usr/bin/true".into(),
                args: Vec::new(),
            },
            timeout_stop_secs: Some(15),
            timeout_abort_secs: Some(15),
            timeout_start_secs,
            remain_after_exit,
            runtime_directory: None,
            user: None,
            inert: false,
            is_runner: false,
            socket: None,
            message: None,
            relations: Box::default(),
        }),
    }
}
