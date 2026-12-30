use std::collections::{BTreeMap, BTreeSet};

use loam_core::manifests::is_reserved_recovery_name;
use loam_core::systemd::{
    validate_service_message, validate_systemd_unit_name, validate_unit_name,
};
use loam_core::units_manifest::{
    check_never_restart_live_propagation, implicit_companion_service, validate_live_etc_rel_path,
    validate_strict_runtime_directory, validate_strict_runtime_socket_or_path,
};
use loam_core::vendor_units::VendorUnitsIndex;

use crate::diag::{Diagnostic, Span, contains_forbidden_secret_marker};
use crate::ir::{
    EtcFileSpec, HostFacts, OwnedResource, ResourceBody, ResourceId, RestartPolicy,
    StateContractSpec, UnitExec, UnitKind, UnitSpec,
};
use crate::schema::VENDOR_MAX_SYSTEM_ID;

/// Phase 5: Fast static IR validation over linked resources (`I3`, `I4`, `I5`,
/// `I7`, `I8`, `I12`, `E6`, and `M2_SPEC.md` §4.2) using the manifest-selected
/// reviewed [`VendorUnitsIndex`] (`S9`).
pub fn validate_linked(
    facts: &HostFacts<'_>,
    resources: &BTreeMap<ResourceId, OwnedResource>,
    vendor: &VendorUnitsIndex,
    diags: &mut Vec<Diagnostic>,
) -> BTreeMap<String, StateContractSpec> {
    let declared_users = validate_accounts(resources, diags);
    let mut state_contracts = BTreeMap::new();
    let mut managed_units = Vec::new();
    let mut unit_spans: BTreeMap<String, Span> = BTreeMap::new();

    for res in resources.values() {
        match &res.body {
            ResourceBody::Unit(u) => {
                validate_unit(facts, res, u, &declared_users, vendor, diags);
                managed_units.push(u.to_managed_unit_entry());
                unit_spans.insert(u.name.clone(), res.span.clone());
            }
            ResourceBody::FirewallPort(p) => validate_firewall_port(res, p, diags),
            ResourceBody::StateContract(sc) => {
                validate_state_contract(res, sc, &declared_users, diags);
                state_contracts.insert(sc.path.clone(), sc.clone());
            }
            ResourceBody::EtcFile(etc) => validate_etc_file(res, etc, diags),
            ResourceBody::AccountGroup(_) | ResourceBody::AccountUser(_) => {}
        }
    }

    // Transitive never-restart-live propagation check across the full unit graph (R3-9, S7).
    for violation in check_never_restart_live_propagation(&managed_units, vendor) {
        let mut diag = Diagnostic::error("E_NEVER_RESTART_LIVE_PROPAGATION", violation.clone());
        for (uname, span) in &unit_spans {
            if violation.contains(&format!("'{uname}'")) {
                diag = diag.with_span(span.clone());
            }
        }
        diags.push(diag);
    }

    state_contracts
}

fn validate_firewall_port(
    res: &OwnedResource,
    p: &crate::ir::FirewallPortSpec,
    diags: &mut Vec<Diagnostic>,
) {
    if p.port == 0 {
        diags.push(
            Diagnostic::error("E_INVALID_PORT", "firewall port 0 is invalid")
                .with_span(res.span.clone()),
        );
    }
    if !p.declared {
        let code = if p.proto.eq_ignore_ascii_case("tcp") {
            "E_UNDECLARED_TCP_PORT"
        } else {
            "E_UNDECLARED_PORT"
        };
        diags.push(
            Diagnostic::error(
                code,
                format!(
                    "undeclared open {}/{} port rejected by policy",
                    p.proto, p.port
                ),
            )
            .with_span(res.span.clone()),
        );
    }
}

fn validate_accounts(
    resources: &BTreeMap<ResourceId, OwnedResource>,
    diags: &mut Vec<Diagnostic>,
) -> BTreeMap<String, (u32, u32)> {
    let declared_gids = validate_groups(resources, diags);
    validate_users(resources, &declared_gids, diags)
}

fn validate_groups(
    resources: &BTreeMap<ResourceId, OwnedResource>,
    diags: &mut Vec<Diagnostic>,
) -> BTreeSet<u32> {
    let mut groups_by_gid: BTreeMap<u32, Vec<(&str, &Span)>> = BTreeMap::new();
    let mut declared_gids = BTreeSet::new();
    for res in resources.values() {
        if let ResourceBody::AccountGroup(g) = &res.body {
            if !is_valid_account_name(&g.name) {
                diags.push(
                    Diagnostic::error(
                        "E_INVALID_ACCOUNT_NAME",
                        format!(
                            "group '{}' has invalid POSIX account name (must match [a-z_][a-z0-9_-]{{0,31}})",
                            g.name
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
            if g.gid <= VENDOR_MAX_SYSTEM_ID {
                diags.push(
                    Diagnostic::error(
                        "E_GID_VENDOR_OVERLAP",
                        format!(
                            "group '{}' gid {} overlaps vendor dynamic range (<= {VENDOR_MAX_SYSTEM_ID})",
                            g.name, g.gid
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
            declared_gids.insert(g.gid);
            groups_by_gid
                .entry(g.gid)
                .or_default()
                .push((g.name.as_str(), &res.span));
        }
    }
    for (gid, entries) in groups_by_gid {
        if entries.len() > 1 {
            let names: Vec<&str> = entries.iter().map(|(n, _)| *n).collect();
            diags.push(
                Diagnostic::error(
                    "E_DUPLICATE_GID",
                    format!("duplicate gid {gid} on groups: {}", names.join(", ")),
                )
                .with_spans(entries.iter().map(|(_, s)| (*s).clone())),
            );
        }
    }
    declared_gids
}

fn validate_users(
    resources: &BTreeMap<ResourceId, OwnedResource>,
    declared_gids: &BTreeSet<u32>,
    diags: &mut Vec<Diagnostic>,
) -> BTreeMap<String, (u32, u32)> {
    let mut users_by_uid: BTreeMap<u32, Vec<(&str, &Span)>> = BTreeMap::new();
    let mut declared_users = BTreeMap::new();
    for res in resources.values() {
        if let ResourceBody::AccountUser(u) = &res.body {
            validate_single_user(res, u, declared_gids, diags);
            users_by_uid
                .entry(u.uid)
                .or_default()
                .push((u.name.as_str(), &res.span));
            declared_users.insert(u.name.clone(), (u.uid, u.gid));
        }
    }
    for (uid, entries) in users_by_uid {
        if entries.len() > 1 {
            let names: Vec<&str> = entries.iter().map(|(n, _)| *n).collect();
            diags.push(
                Diagnostic::error(
                    "E_DUPLICATE_UID",
                    format!("duplicate uid {uid} on users: {}", names.join(", ")),
                )
                .with_spans(entries.iter().map(|(_, s)| (*s).clone())),
            );
        }
    }
    declared_users
}

fn validate_single_user(
    res: &OwnedResource,
    u: &crate::ir::AccountUserSpec,
    declared_gids: &BTreeSet<u32>,
    diags: &mut Vec<Diagnostic>,
) {
    if !is_valid_account_name(&u.name) {
        diags.push(
            Diagnostic::error(
                "E_INVALID_ACCOUNT_NAME",
                format!(
                    "user '{}' has invalid POSIX account name (must match [a-z_][a-z0-9_-]{{0,31}})",
                    u.name
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if u.uid <= VENDOR_MAX_SYSTEM_ID {
        diags.push(
            Diagnostic::error(
                "E_UID_VENDOR_OVERLAP",
                format!(
                    "user '{}' uid {} overlaps vendor dynamic range (<= {VENDOR_MAX_SYSTEM_ID})",
                    u.name, u.uid
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if !declared_gids.contains(&u.gid) {
        diags.push(
            Diagnostic::error(
                "E_UNKNOWN_GID",
                format!("user '{}' references undeclared gid {}", u.name, u.gid),
            )
            .with_span(res.span.clone()),
        );
    }
    if u.plaintext_password.is_some() {
        diags.push(
            Diagnostic::error(
                "E_PLAINTEXT_SECRET",
                format!(
                    "user '{}' contains a forbidden plaintext password (I8)",
                    u.name
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if !is_safe_account_path(&u.home) {
        diags.push(
            Diagnostic::error(
                "E_INVALID_PATH",
                format!(
                    "user '{}' has invalid home path (must be normalized absolute with no ':', whitespace, or control chars)",
                    u.name
                ),
            )
            .with_span(res.span.clone()),
        );
    } else if !is_approved_nonroot_home_path(&u.home) {
        diags.push(
            Diagnostic::error(
                "E_UNSAFE_HOME_PATH",
                format!(
                    "user '{}' home path '{}' must reside strictly under /home/<name> or /var/lib/<name> (excluding protected system dirs)",
                    u.name, u.home
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if let Some(shell) = &u.shell
        && !is_safe_account_path(shell)
    {
        diags.push(
            Diagnostic::error(
                "E_INVALID_PATH",
                format!(
                    "user '{}' has invalid shell path (must be normalized absolute with no ':', whitespace, or control chars)",
                    u.name
                ),
            )
            .with_span(res.span.clone()),
        );
    }
}

fn validate_unit(
    facts: &HostFacts<'_>,
    res: &OwnedResource,
    u: &UnitSpec,
    declared_users: &BTreeMap<String, (u32, u32)>,
    vendor: &VendorUnitsIndex,
    diags: &mut Vec<Diagnostic>,
) {
    validate_unit_identity(res, u, declared_users, vendor, diags);
    validate_unit_edges_and_paths(res, u, vendor, diags);
    validate_unit_timeouts(res, u, diags);
    validate_unit_exec(facts, res, u, diags);
    validate_unit_strings_and_secrets(res, u, diags);
}

fn validate_unit_strings_and_secrets(
    res: &OwnedResource,
    u: &UnitSpec,
    diags: &mut Vec<Diagnostic>,
) {
    if contains_forbidden_secret_marker(&u.description) {
        diags.push(
            Diagnostic::error(
                "E_PLAINTEXT_SECRET",
                format!(
                    "unit '{}' description contains forbidden plaintext secret marker (I8)",
                    u.name
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if let Some(sock) = &u.socket
        && let Err(err) = validate_strict_runtime_socket_or_path(sock)
    {
        diags.push(
            Diagnostic::error(
                "E_INVALID_SOCKET",
                format!("unit '{}' invalid socket: {err}", u.name),
            )
            .with_span(res.span.clone()),
        );
    }
    if let Some(msg) = &u.message {
        if let Err(err) = validate_service_message(msg) {
            diags.push(
                Diagnostic::error(
                    "E_INVALID_SERVICE_MESSAGE",
                    format!("unit '{}' invalid message: {err}", u.name),
                )
                .with_span(res.span.clone()),
            );
        }
        if contains_forbidden_secret_marker(msg) {
            diags.push(
                Diagnostic::error(
                    "E_PLAINTEXT_SECRET",
                    format!(
                        "unit '{}' message contains forbidden plaintext secret marker (I8)",
                        u.name
                    ),
                )
                .with_span(res.span.clone()),
            );
        }
    }
}

fn validate_unit_edges_and_paths(
    res: &OwnedResource,
    u: &UnitSpec,
    vendor: &VendorUnitsIndex,
    diags: &mut Vec<Diagnostic>,
) {
    if let Some(rd) = &u.runtime_directory
        && let Err(err) = validate_strict_runtime_directory(rd)
    {
        diags.push(
            Diagnostic::error(
                "E_INVALID_RUNTIME_DIR",
                format!("unit '{}' invalid RuntimeDirectory: {err}", u.name),
            )
            .with_span(res.span.clone()),
        );
    }
    validate_unit_aliases(res, u, vendor, diags);
    validate_unit_dependency_edges(res, u, vendor, diags);
}

fn validate_unit_aliases(
    res: &OwnedResource,
    u: &UnitSpec,
    vendor: &VendorUnitsIndex,
    diags: &mut Vec<Diagnostic>,
) {
    for alias in &u.relations.aliases {
        if let Err(err) = validate_systemd_unit_name(alias) {
            diags.push(
                Diagnostic::error(
                    "E_INVALID_UNIT_NAME",
                    format!("unit '{}' alias '{alias}': {err}", u.name),
                )
                .with_span(res.span.clone()),
            );
        }
        if is_reserved_recovery_name(alias) {
            diags.push(
                Diagnostic::error(
                    "E_RESERVED_RECOVERY_UNIT",
                    format!(
                        "unit '{}' alias '{alias}' matches reserved recovery prefix (I6)",
                        u.name
                    ),
                )
                .with_span(res.span.clone()),
            );
        }
        if vendor.matches_vendor_unit(alias) {
            diags.push(
                Diagnostic::error(
                    "E_VENDOR_UNIT_SHADOW",
                    format!(
                        "unit '{}' alias '{alias}' collides with vendor unit namespace (I3)",
                        u.name
                    ),
                )
                .with_span(res.span.clone()),
            );
        }
    }
}

fn validate_unit_dependency_edges(
    res: &OwnedResource,
    u: &UnitSpec,
    vendor: &VendorUnitsIndex,
    diags: &mut Vec<Diagnostic>,
) {
    let rel = &u.relations;
    let activation_edges: &[(&str, &[String])] = &[
        ("WantedBy", &rel.wanted_by),
        ("RequiredBy", &rel.required_by),
        ("Wants", &rel.wants),
        ("Requires", &rel.requires),
        ("Requisite", &rel.requisite),
        ("PartOf", &rel.part_of),
        ("BindsTo", &rel.binds_to),
    ];
    let ordering_edges: &[(&str, &[String])] = &[
        ("After", &rel.after),
        ("Before", &rel.before),
        ("Conflicts", &rel.conflicts),
    ];
    for (dir, list) in activation_edges.iter().chain(ordering_edges.iter()) {
        for target in *list {
            if let Err(err) = validate_systemd_unit_name(target) {
                diags.push(
                    Diagnostic::error(
                        "E_INVALID_UNIT_NAME",
                        format!("unit '{}' {dir}='{target}': {err}", u.name),
                    )
                    .with_span(res.span.clone()),
                );
            }
            if is_reserved_recovery_name(target) {
                diags.push(
                    Diagnostic::error(
                        "E_RESERVED_RECOVERY_UNIT",
                        format!(
                            "unit '{}' {dir}='{target}' references reserved recovery prefix (I6)",
                            u.name
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
        }
    }
    for (dir, list) in activation_edges {
        for target in *list {
            if vendor.matches_vendor_unit(target) && !vendor.allows_vendor_edge(target) {
                diags.push(
                    Diagnostic::error(
                        "E_UNREVIEWED_VENDOR_EDGE",
                        format!(
                            "unit '{}' {dir}='{target}' introduces unreviewed vendor enablement/dependency edge (I3)",
                            u.name
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
        }
    }
    let managed = u.to_managed_unit_entry();
    if let Ok(Some(companion)) = implicit_companion_service(&managed.name, managed.kind) {
        if is_reserved_recovery_name(&companion) {
            diags.push(
                Diagnostic::error(
                    "E_RESERVED_RECOVERY_UNIT",
                    format!(
                        "unit '{}' implicitly activates reserved recovery unit '{companion}' (I6)",
                        u.name
                    ),
                )
                .with_span(res.span.clone()),
            );
        } else if vendor.matches_vendor_unit(&companion) && !vendor.allows_vendor_edge(&companion) {
            diags.push(
                Diagnostic::error(
                    "E_UNREVIEWED_VENDOR_EDGE",
                    format!(
                        "unit '{}' implicitly activates unreviewed vendor unit '{companion}' (I3)",
                        u.name
                    ),
                )
                .with_span(res.span.clone()),
            );
        }
    }
}

fn validate_unit_identity(
    res: &OwnedResource,
    u: &UnitSpec,
    declared_users: &BTreeMap<String, (u32, u32)>,
    vendor: &VendorUnitsIndex,
    diags: &mut Vec<Diagnostic>,
) {
    if let ResourceId::Unit(id_name) = &res.id
        && id_name != &u.name
    {
        diags.push(
            Diagnostic::error(
                "E_UNIT_ID_MISMATCH",
                format!("unit resource id '{id_name}' != unit.name '{}'", u.name),
            )
            .with_span(res.span.clone()),
        );
    }
    if let Err(err) = validate_unit_name(&u.name) {
        diags.push(
            Diagnostic::error("E_INVALID_UNIT_NAME", format!("{err}")).with_span(res.span.clone()),
        );
    }
    if is_reserved_recovery_name(&u.name) {
        diags.push(
            Diagnostic::error(
                "E_RESERVED_RECOVERY_UNIT",
                format!(
                    "unit '{}' is reserved for trusted base recovery (I6)",
                    u.name
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if vendor.matches_vendor_unit(&u.name) {
        diags.push(
            Diagnostic::error(
                "E_VENDOR_UNIT_SHADOW",
                format!("unit '{}' collides with vendor unit namespace (I3)", u.name),
            )
            .with_span(res.span.clone()),
        );
    }
    if u.is_runner {
        if u.restart_policy != RestartPolicy::NeverRestartLive {
            diags.push(
                Diagnostic::error(
                    "E_RUNNER_LIVE_RESTART",
                    format!(
                        "runner unit '{}' must use RestartPolicy::NeverRestartLive",
                        u.name
                    ),
                )
                .with_span(res.span.clone()),
            );
        }
        // Runners must always run under an explicitly declared non-root account.
        match &u.user {
            Some(user) if declared_users.contains_key(user) => {}
            Some(user) => diags.push(
                Diagnostic::error(
                    "E_RUNNER_UNKNOWN_USER",
                    format!(
                        "runner unit '{}' references undeclared user '{user}'",
                        u.name
                    ),
                )
                .with_span(res.span.clone()),
            ),
            None => diags.push(
                Diagnostic::error(
                    "E_RUNNER_UNKNOWN_USER",
                    format!("runner unit '{}' must declare a non-root user", u.name),
                )
                .with_span(res.span.clone()),
            ),
        }
    } else if let Some(user) = &u.user
        && user != "root"
        && !declared_users.contains_key(user)
    {
        diags.push(
            Diagnostic::error(
                "E_UNIT_UNKNOWN_USER",
                format!("unit '{}' references undeclared user '{user}'", u.name),
            )
            .with_span(res.span.clone()),
        );
    }
}

fn validate_unit_timeouts(res: &OwnedResource, u: &UnitSpec, diags: &mut Vec<Diagnostic>) {
    if !u.timeout_stop_secs.is_some_and(|s| (1..=300).contains(&s)) {
        diags.push(
            Diagnostic::error(
                "E_UNBOUNDED_STOP_TIMEOUT",
                format!(
                    "managed unit '{}' must declare finite TimeoutStopSec in 1..=300s (got {:?})",
                    u.name, u.timeout_stop_secs
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if !u.timeout_abort_secs.is_some_and(|s| (1..=300).contains(&s)) {
        diags.push(
            Diagnostic::error(
                "E_UNBOUNDED_ABORT_TIMEOUT",
                format!(
                    "managed unit '{}' must declare finite TimeoutAbortSec in 1..=300s (got {:?})",
                    u.name, u.timeout_abort_secs
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if u.kind == UnitKind::Oneshot
        && u.restart_policy == RestartPolicy::RestartOnChange
        && !u.timeout_start_secs.is_some_and(|s| (1..=60).contains(&s))
    {
        diags.push(
            Diagnostic::error(
                "E_UNBOUNDED_ONESHOT_START",
                format!(
                    "restart-on-change oneshot '{}' must declare finite TimeoutStartSec in 1..=60s regardless of RemainAfterExit (got {:?})",
                    u.name, u.timeout_start_secs
                ),
            )
            .with_span(res.span.clone()),
        );
    }
}

fn validate_unit_exec(
    facts: &HostFacts<'_>,
    res: &OwnedResource,
    u: &UnitSpec,
    diags: &mut Vec<Diagnostic>,
) {
    match &u.exec {
        UnitExec::AppRef { app_ref, args } => {
            if let Err(err) = app_ref.validate() {
                diags.push(
                    Diagnostic::error(
                        "E_INVALID_APP_REF",
                        format!("unit '{}' invalid AppRef: {err}", u.name),
                    )
                    .with_span(res.span.clone()),
                );
            }
            if !facts.manifest.apps.contains_key(&app_ref.app) {
                diags.push(
                    Diagnostic::error(
                        "E_UNKNOWN_APP",
                        format!(
                            "unit '{}' references undeclared app '{}'",
                            u.name, app_ref.app
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
            if args.iter().any(|a| a.contains("/opt/loam/apps/")) {
                diags.push(
                    Diagnostic::error(
                        "E_OPAQUE_APP_LITERAL",
                        format!(
                            "unit '{}' args embed an opaque /opt/loam/apps/ path instead of symbolic AppRef (I12)",
                            u.name
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
            if args.iter().any(|a| contains_forbidden_secret_marker(a)) {
                diags.push(
                    Diagnostic::error(
                        "E_PLAINTEXT_SECRET",
                        format!(
                            "unit '{}' args contain forbidden plaintext secret marker (I8)",
                            u.name
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
        }
        UnitExec::Static { program, args } => {
            if program.contains("/opt/loam/apps/")
                || args.iter().any(|a| a.contains("/opt/loam/apps/"))
            {
                diags.push(
                    Diagnostic::error(
                        "E_OPAQUE_APP_LITERAL",
                        format!(
                            "unit '{}' embeds an opaque /opt/loam/apps/ path instead of symbolic AppRef (I12)",
                            u.name
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
            if contains_forbidden_secret_marker(program)
                || args.iter().any(|a| contains_forbidden_secret_marker(a))
            {
                diags.push(
                    Diagnostic::error(
                        "E_PLAINTEXT_SECRET",
                        format!(
                            "unit '{}' exec command contains forbidden plaintext secret marker (I8)",
                            u.name
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
        }
    }
}

fn validate_state_contract(
    res: &OwnedResource,
    sc: &StateContractSpec,
    declared_users: &BTreeMap<String, (u32, u32)>,
    diags: &mut Vec<Diagnostic>,
) {
    if !is_normalized_abs_path(&sc.path) {
        diags.push(
            Diagnostic::error(
                "E_INVALID_STATE_PATH",
                format!(
                    "state contract path '{}' must be normalized absolute",
                    sc.path
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if sc.reads.is_empty() || !sc.may_write.is_subset(&sc.reads) {
        diags.push(
            Diagnostic::error(
                "E_INVALID_STATE_CONTRACT",
                format!(
                    "state contract '{}' requires non-empty reads and may_write ⊆ reads",
                    sc.path
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if sc.owner_user == "root" {
        if sc.uid != 0 || sc.gid != 0 {
            diags.push(
                Diagnostic::error(
                    "E_STATE_OWNER_MISMATCH",
                    format!(
                        "state contract '{}' owned by root must have uid=0 gid=0 (got {}:{})",
                        sc.path, sc.uid, sc.gid
                    ),
                )
                .with_span(res.span.clone()),
            );
        }
    } else {
        match declared_users.get(&sc.owner_user) {
            Some(&(uid, gid)) if uid == sc.uid && gid == sc.gid => {}
            Some(&(uid, gid)) => diags.push(
                Diagnostic::error(
                    "E_STATE_OWNER_MISMATCH",
                    format!(
                        "state contract '{}' owner '{}' uid:gid {}:{} disagrees with account {}:{}",
                        sc.path, sc.owner_user, sc.uid, sc.gid, uid, gid
                    ),
                )
                .with_span(res.span.clone()),
            ),
            None => diags.push(
                Diagnostic::error(
                    "E_STATE_OWNER_MISMATCH",
                    format!(
                        "state contract '{}' references undeclared owner user '{}'",
                        sc.path, sc.owner_user
                    ),
                )
                .with_span(res.span.clone()),
            ),
        }
    }
}

fn validate_etc_file(res: &OwnedResource, etc: &EtcFileSpec, diags: &mut Vec<Diagnostic>) {
    if !is_normalized_abs_path(&etc.path) || !etc.path.starts_with("/etc/") {
        diags.push(
            Diagnostic::error(
                "E_INVALID_ETC_PATH",
                format!("EtcFile path '{}' must be normalized under /etc/", etc.path),
            )
            .with_span(res.span.clone()),
        );
    } else if let Some(rel) = etc.path.strip_prefix("/etc/") {
        if rel == "systemd" || rel.starts_with("systemd/") {
            if validate_live_etc_rel_path(rel).is_err() {
                diags.push(
                    Diagnostic::error(
                        "E_OPAQUE_UNIT_BYPASS",
                        format!(
                            "EtcFile '{}' targets prohibited /etc/systemd path (only /etc/systemd/user.conf.d/*.conf is allowed in M2)",
                            etc.path
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
        } else if !etc.boot_critical
            && let Err(err) = validate_live_etc_rel_path(rel)
        {
            diags.push(
                Diagnostic::error(
                    "E_INVALID_ETC_PATH",
                    format!("EtcFile '{}': {err}", etc.path),
                )
                .with_span(res.span.clone()),
            );
        }
    }
    if etc.content.contains("/opt/loam/apps/") {
        diags.push(
            Diagnostic::error(
                "E_OPAQUE_APP_LITERAL",
                format!(
                    "EtcFile '{}' contains an opaque /opt/loam/apps/ literal instead of symbolic AppRef (I12)",
                    etc.path
                ),
            )
            .with_span(res.span.clone()),
        );
    }
    if contains_forbidden_secret_marker(&etc.content) {
        diags.push(
            Diagnostic::error(
                "E_PLAINTEXT_SECRET",
                format!(
                    "EtcFile '{}' contains plaintext private key material (I8)",
                    etc.path
                ),
            )
            .with_span(res.span.clone()),
        );
    }
}

fn is_valid_account_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 || name == "root" {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Restricts non-root account home directories strictly to a single child
/// component directly beneath `/home/<name>` or `/var/lib/<name>` (excluding
/// protected system state dirs like `/var/lib/loam`, `/var/lib/systemd`,
/// `/var/lib/pacman`) so one account can never own `/etc` or a nested directory
/// inside another account's home (R2-4).
pub fn is_approved_nonroot_home_path(path: &str) -> bool {
    if !is_safe_account_path(path) {
        return false;
    }
    if let Some(rest) = path.strip_prefix("/home/") {
        return !rest.is_empty() && !rest.contains('/');
    }
    if let Some(rest) = path.strip_prefix("/var/lib/") {
        return !rest.is_empty()
            && !rest.contains('/')
            && !matches!(rest, "loam" | "systemd" | "pacman");
    }
    false
}

fn is_safe_account_path(path: &str) -> bool {
    is_normalized_abs_path(path)
        && !path
            .bytes()
            .any(|b| b == b':' || b.is_ascii_whitespace() || b.is_ascii_control())
}

fn is_normalized_abs_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() < 2 || path.ends_with('/') {
        return false;
    }
    path[1..]
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}
