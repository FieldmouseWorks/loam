use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use loam_core::app_ref::AppRef;
use loam_core::vendor_units::{VendorUnitsBaseline, VendorUnitsIndex};

use crate::diag::{
    Diagnostic, SourceMap, Span, byte_offset_to_line_col, contains_forbidden_secret_marker,
};
use crate::ir::{
    Capability, CapabilityKey, Cardinality, Contribution, EtcFileSpec, HealthProbeSpec, HostFacts,
    LinkedHost, OverridePatch, OverrideSpec, OwnedCapability, OwnedRequirement, OwnedResource,
    ResourceBody, ResourceId,
};
use crate::modules::{boot_inv, health};
use crate::registry::{STATIC_MODULES, declare_all, declare_in_order};
use crate::schema::{CANONICAL_TARGET, HostManifest, SUPPORTED_SCHEMA};
use crate::scratch::read_confined_fixture_file;
use crate::validate::validate_linked;

/// Returns the compile-time repository `fixtures/` directory for pure
/// in-memory unit tests without a manifest path (never depends on process CWD).
pub fn default_fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

/// Normalizes a manifest file's parent directory (turning empty parent into `.`).
pub fn manifest_fixture_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Runs the full 5-phase compiler pipeline (`Decode -> Declare -> Resolve ->
/// Link -> Validate`) on a TOML manifest file.
pub fn compile_manifest_file(path: &Path) -> Result<LinkedHost, Vec<Diagnostic>> {
    let file = path.display().to_string();
    let src = std::fs::read_to_string(path).map_err(|e| {
        vec![Diagnostic::error(
            "E_IO",
            format!("failed to read manifest '{file}': {e}"),
        )]
    })?;
    let fixture_dir = manifest_fixture_dir(path);
    compile_manifest_str_in_dir(&file, &src, &fixture_dir)
}

/// Runs the full 5-phase compiler pipeline on an in-memory TOML manifest string,
/// resolving supplemental baselines against the repository `fixtures/` directory
/// independently of process working directory (`R2-1`).
pub fn compile_manifest_str(file: &str, src: &str) -> Result<LinkedHost, Vec<Diagnostic>> {
    let fixture_dir = default_fixtures_dir();
    compile_manifest_str_in_dir(file, src, &fixture_dir)
}

/// Runs the full 5-phase compiler pipeline on an in-memory TOML manifest string
/// using an explicit `fixture_dir` (`R2-1`).
pub fn compile_manifest_str_in_dir(
    file: &str,
    src: &str,
    fixture_dir: &Path,
) -> Result<LinkedHost, Vec<Diagnostic>> {
    let order: Vec<usize> = (0..STATIC_MODULES.len()).collect();
    compile_manifest_with_order_in_dir(file, src, &order, fixture_dir)
}

/// Runs the full 5-phase pipeline with an explicit module declaration
/// permutation (used by `E4` to prove declaration-order independence).
pub fn compile_manifest_with_order_in_dir(
    file: &str,
    src: &str,
    module_order: &[usize],
    fixture_dir: &Path,
) -> Result<LinkedHost, Vec<Diagnostic>> {
    let (manifest, source_map) = decode_manifest_str(file, src)?;
    let facts = HostFacts {
        manifest: &manifest,
        source_map: &source_map,
        fixture_dir,
    };
    let contributions = declare_in_order(&facts, module_order)?;
    link_contributions(&facts, contributions)
}

/// Phase 1: Decode strict TOML + build sidecar `SourceMap` + validate schema,
/// target, distribution, machine identity, and declared app refs.
pub fn decode_manifest_str(
    file: &str,
    src: &str,
) -> Result<(HostManifest, SourceMap), Vec<Diagnostic>> {
    let source_map = SourceMap::from_toml(file, src);
    let manifest = match HostManifest::from_toml_str(src) {
        Ok(m) => m,
        Err(err) => {
            let (line, col) = err
                .span()
                .map_or((1, 1), |range| byte_offset_to_line_col(src, range.start));
            let msg = err.message().to_string();
            let code = if msg.contains("unknown field") {
                "E_UNKNOWN_FIELD"
            } else {
                "E_DECODE"
            };
            let span = Span {
                file: file.to_string(),
                line,
                col,
                owner: Some("decoder".into()),
                label: Some("invalid TOML".into()),
            };
            return Err(vec![Diagnostic::error(code, msg).with_span(span)]);
        }
    };

    let mut diags = Vec::new();
    validate_decoded_header(&manifest, &source_map, &mut diags);
    validate_decoded_base_and_apps(&manifest, &source_map, &mut diags);
    if !diags.is_empty() {
        sort_diagnostics(&mut diags);
        return Err(diags);
    }
    Ok((manifest, source_map))
}

/// Runs Phase 1 + Phase 2 and returns raw `Contribution`s before linking so
/// `E5`/`E6` negative tests can inject linker-level defects directly.
pub fn decode_and_declare_in_dir(
    file: &str,
    src: &str,
    fixture_dir: &Path,
) -> Result<(HostManifest, SourceMap, Vec<Contribution>), Vec<Diagnostic>> {
    let (manifest, source_map) = decode_manifest_str(file, src)?;
    let facts = HostFacts {
        manifest: &manifest,
        source_map: &source_map,
        fixture_dir,
    };
    let contributions = declare_all(&facts)?;
    Ok((manifest, source_map, contributions))
}

/// Resolves and fully validates (`S9`) the manifest-selected
/// `base.vendor_units_baseline` strictly from `facts.fixture_dir` (`R2-1`,
/// zero CWD-dependent guessing).
fn resolve_manifest_vendor_baseline(
    facts: &HostFacts<'_>,
) -> Result<(VendorUnitsBaseline, VendorUnitsIndex), Diagnostic> {
    let rel = &facts.manifest.base.vendor_units_baseline;
    let span = facts.source_map.span_for(
        "base.vendor_units_baseline",
        Some("linker"),
        Some("vendor units baseline"),
    );
    let make_err =
        |msg: String| Diagnostic::error("E_VENDOR_BASELINE", msg).with_span(span.clone());
    let raw = read_confined_fixture_file(facts.fixture_dir, rel)
        .map_err(|e| make_err(format!("loading vendor_units_baseline '{rel}': {e:#}")))?;
    let text = String::from_utf8(raw)
        .map_err(|e| make_err(format!("vendor_units_baseline '{rel}' is not UTF-8: {e}")))?;
    let baseline: VendorUnitsBaseline = toml::from_str(&text)
        .map_err(|e| make_err(format!("parsing vendor_units_baseline '{rel}': {e}")))?;
    baseline
        .validate()
        .map_err(|e| make_err(format!("validating vendor_units_baseline '{rel}': {e:#}")))?;
    let index = baseline
        .to_index()
        .map_err(|e| make_err(format!("indexing vendor_units_baseline '{rel}': {e:#}")))?;
    Ok((baseline, index))
}

/// Runs Phases 3 (`Resolve`), 4 (`Link`), and 5 (`Validate`) over pure module
/// `Contribution`s. Order of `contributions` never affects outputs or
/// diagnostics.
pub fn link_contributions(
    facts: &HostFacts<'_>,
    contributions: Vec<Contribution>,
) -> Result<LinkedHost, Vec<Diagnostic>> {
    let mut diags = Vec::new();
    let (vendor_units_baseline, vendor_units_index) = match resolve_manifest_vendor_baseline(facts)
    {
        Ok(pair) => pair,
        Err(diag) => {
            diags.push(diag);
            sort_diagnostics(&mut diags);
            return Err(diags);
        }
    };
    let resolved = resolve_capabilities(&contributions, &mut diags);
    let (resources, boot_blockers) = link_resources(facts, &contributions, &resolved, &mut diags);
    let state_contracts = validate_linked(facts, &resources, &vendor_units_index, &mut diags);

    if !diags.is_empty() {
        sort_diagnostics(&mut diags);
        return Err(diags);
    }

    let mut base_packages = facts.manifest.base.packages.clone();
    base_packages.sort();
    base_packages.dedup();

    Ok(LinkedHost {
        host_name: facts.manifest.host.name.clone(),
        target: facts.manifest.host.target.clone(),
        timezone: facts.manifest.host.timezone.clone(),
        machine_id: facts.manifest.host.machine_id.clone(),
        base_distribution: facts.manifest.base.distribution.clone(),
        base_kernel_package: facts.manifest.base.kernel_package.clone(),
        base_vendor_units_baseline: facts.manifest.base.vendor_units_baseline.clone(),
        vendor_units_baseline,
        vendor_units_index,
        base_packages,
        confirm_seconds: facts.manifest.deploy.confirm_seconds,
        network_probe: facts.manifest.deploy.network_probe.clone(),
        apps: facts.manifest.apps.clone(),
        resources,
        boot_blockers,
        health_probes: resolved.health_probes,
        git_tool_binary: resolved.git_tool_binary,
        state_contracts,
    })
}

fn validate_decoded_header(
    manifest: &HostManifest,
    source_map: &SourceMap,
    diags: &mut Vec<Diagnostic>,
) {
    if manifest.schema != SUPPORTED_SCHEMA {
        diags.push(
            Diagnostic::error(
                "E_SCHEMA_VERSION",
                format!(
                    "unsupported schema version {}, expected {SUPPORTED_SCHEMA}",
                    manifest.schema
                ),
            )
            .with_span(source_map.span_for(
                "schema",
                Some("decoder"),
                Some("schema version"),
            )),
        );
    }
    if !is_valid_host_name(&manifest.host.name) {
        diags.push(
            Diagnostic::error(
                "E_INVALID_HOST_NAME",
                format!(
                    "invalid host name '{}': expected lowercase ASCII [a-z0-9-], 1..=63 chars",
                    manifest.host.name
                ),
            )
            .with_span(source_map.span_for(
                "host.name",
                Some("decoder"),
                Some("host name"),
            )),
        );
    }
    if manifest.host.target != CANONICAL_TARGET {
        diags.push(
            Diagnostic::error(
                "E_UNSUPPORTED_TARGET",
                format!(
                    "unsupported target '{}', expected '{CANONICAL_TARGET}'",
                    manifest.host.target
                ),
            )
            .with_span(source_map.span_for(
                "host.target",
                Some("decoder"),
                Some("target"),
            )),
        );
    }
    if manifest.host.timezone.is_empty()
        || manifest.host.timezone.len() > 64
        || !manifest
            .host
            .timezone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
        || manifest.host.timezone.contains("..")
    {
        diags.push(
            Diagnostic::error("E_INVALID_TIMEZONE", "invalid host.timezone value")
                .with_span(source_map.span_for("host.timezone", Some("decoder"), Some("timezone"))),
        );
    }
    if contains_forbidden_secret_marker(&manifest.host.name)
        || contains_forbidden_secret_marker(&manifest.host.timezone)
        || contains_forbidden_secret_marker(&manifest.base.vendor_units_baseline)
        || manifest.runners.iter().any(|r| {
            contains_forbidden_secret_marker(&r.name)
                || contains_forbidden_secret_marker(&r.repository)
        })
    {
        diags.push(
            Diagnostic::error(
                "E_PLAINTEXT_SECRET",
                "host manifest contains a forbidden plaintext secret marker (I8)",
            )
            .with_span(source_map.span_for(
                "host",
                Some("decoder"),
                Some("secret marker"),
            )),
        );
    }
    if !is_valid_machine_id(&manifest.host.machine_id) {
        diags.push(
            Diagnostic::error(
                "E_INVALID_MACHINE_ID",
                format!(
                    "invalid machine_id '{}': expected 32 lowercase hex characters",
                    manifest.host.machine_id
                ),
            )
            .with_span(source_map.span_for(
                "host.machine_id",
                Some("decoder"),
                Some("machine_id"),
            )),
        );
    }
}

fn validate_decoded_base_and_apps(
    manifest: &HostManifest,
    source_map: &SourceMap,
    diags: &mut Vec<Diagnostic>,
) {
    if manifest.base.distribution != "arch" {
        diags.push(
            Diagnostic::error(
                "E_UNSUPPORTED_DISTRO",
                format!(
                    "unsupported base distribution '{}', expected 'arch'",
                    manifest.base.distribution
                ),
            )
            .with_span(source_map.span_for(
                "base.distribution",
                Some("decoder"),
                Some("distribution"),
            )),
        );
    }
    if manifest.base.kernel_package != "linux-lts" {
        diags.push(
            Diagnostic::error(
                "E_UNSUPPORTED_KERNEL",
                format!(
                    "unsupported kernel_package '{}', expected 'linux-lts'",
                    manifest.base.kernel_package
                ),
            )
            .with_span(source_map.span_for(
                "base.kernel_package",
                Some("decoder"),
                Some("kernel_package"),
            )),
        );
    }
    if !(30..=3600).contains(&manifest.deploy.confirm_seconds) {
        diags.push(
            Diagnostic::error(
                "E_INVALID_CONFIRM_WINDOW",
                format!(
                    "deploy.confirm_seconds {} out of bounded range 30..=3600",
                    manifest.deploy.confirm_seconds
                ),
            )
            .with_span(source_map.span_for(
                "deploy.confirm_seconds",
                Some("decoder"),
                Some("confirm_seconds"),
            )),
        );
    }
    validate_decoded_apps_and_secrets(manifest, source_map, diags);
}

fn validate_decoded_apps_and_secrets(
    manifest: &HostManifest,
    source_map: &SourceMap,
    diags: &mut Vec<Diagnostic>,
) {
    for (app_name, spec) in &manifest.apps {
        if contains_forbidden_secret_marker(app_name)
            || contains_forbidden_secret_marker(&spec.source)
            || contains_forbidden_secret_marker(&spec.binary)
        {
            diags.push(
                Diagnostic::error(
                    "E_PLAINTEXT_SECRET",
                    "app declaration contains a forbidden plaintext secret marker (I8)",
                )
                .with_span(source_map.span_for(
                    &format!("apps.{app_name}"),
                    Some("decoder"),
                    Some("secret marker in app declaration"),
                )),
            );
        }
        let app_ref = AppRef {
            app: app_name.clone(),
            rel_path: spec.binary.clone(),
        };
        if let Err(err) = app_ref.validate() {
            diags.push(
                Diagnostic::error(
                    "E_INVALID_APP_REF",
                    format!("app '{app_name}' invalid binary '{}': {err}", spec.binary),
                )
                .with_span(source_map.span_for(
                    &format!("apps.{app_name}.binary"),
                    Some("decoder"),
                    Some("invalid AppRef"),
                )),
            );
        }
    }
    if manifest
        .base
        .packages
        .iter()
        .any(|p| contains_forbidden_secret_marker(p))
        || manifest
            .accounts
            .groups
            .keys()
            .any(|g| contains_forbidden_secret_marker(g))
        || manifest.accounts.users.iter().any(|(u, spec)| {
            contains_forbidden_secret_marker(u)
                || contains_forbidden_secret_marker(&spec.home)
                || spec
                    .shell
                    .as_deref()
                    .is_some_and(contains_forbidden_secret_marker)
        })
    {
        diags.push(
            Diagnostic::error(
                "E_PLAINTEXT_SECRET",
                "host manifest contains a forbidden plaintext secret marker (I8)",
            )
            .with_span(source_map.span_for(
                "host",
                Some("decoder"),
                Some("secret marker"),
            )),
        );
    }
}

struct ResolvedCapabilities {
    by_key: BTreeMap<CapabilityKey, Vec<OwnedCapability>>,
    boot_blocker_req_spans: Vec<Span>,
    git_tool_binary: Option<String>,
    health_probes: Vec<HealthProbeSpec>,
}

fn resolve_capabilities(
    contributions: &[Contribution],
    diags: &mut Vec<Diagnostic>,
) -> ResolvedCapabilities {
    let mut by_key: BTreeMap<CapabilityKey, Vec<OwnedCapability>> = BTreeMap::new();
    let mut requires: Vec<OwnedRequirement> = Vec::new();

    for c in contributions {
        for cap in &c.provides {
            by_key
                .entry(cap.capability.key())
                .or_default()
                .push(cap.clone());
        }
        requires.extend(c.requires.iter().cloned());
    }

    for providers in by_key.values_mut() {
        providers.sort_by(|a, b| {
            (&a.capability, &a.owner, &a.span).cmp(&(&b.capability, &b.owner, &b.span))
        });
    }
    requires.sort_by(|a, b| (a.key, &a.owner, &a.span).cmp(&(b.key, &b.owner, &b.span)));

    let mut singleton_keys_checked = BTreeSet::new();
    for req in &requires {
        if req.cardinality == Cardinality::Singleton {
            singleton_keys_checked.insert(req.key);
            let providers = by_key.get(&req.key).map_or(&[][..], Vec::as_slice);
            if providers.is_empty() {
                diags.push(
                    Diagnostic::error(
                        "E_UNRESOLVED_SINGLETON",
                        format!(
                            "module '{}' requires singleton capability {} but no module provides it",
                            req.owner, req.key
                        ),
                    )
                    .with_span(req.span.clone()),
                );
            } else if providers.len() > 1 {
                let owners: Vec<&str> = providers.iter().map(|p| p.owner.as_str()).collect();
                let mut spans = vec![req.span.clone()];
                spans.extend(providers.iter().map(|p| p.span.clone()));
                diags.push(
                    Diagnostic::error(
                        "E_DUPLICATE_SINGLETON",
                        format!(
                            "singleton capability {} provided {} times (owners: {})",
                            req.key,
                            providers.len(),
                            owners.join(", ")
                        ),
                    )
                    .with_spans(spans),
                );
            }
        }
    }

    if !singleton_keys_checked.contains(&CapabilityKey::ToolRefGit)
        && let Some(providers) = by_key.get(&CapabilityKey::ToolRefGit)
        && providers.len() > 1
    {
        let owners: Vec<&str> = providers.iter().map(|p| p.owner.as_str()).collect();
        diags.push(
            Diagnostic::error(
                "E_DUPLICATE_SINGLETON",
                format!(
                    "singleton capability {} provided {} times (owners: {})",
                    CapabilityKey::ToolRefGit,
                    providers.len(),
                    owners.join(", ")
                ),
            )
            .with_spans(providers.iter().map(|p| p.span.clone())),
        );
    }

    let git_tool_binary = by_key
        .get(&CapabilityKey::ToolRefGit)
        .and_then(|v| v.first())
        .and_then(|c| match &c.capability {
            Capability::ToolRefGit { binary } => Some(binary.clone()),
            _ => None,
        });

    let boot_blocker_req_spans: Vec<Span> = requires
        .iter()
        .filter(|r| r.key == CapabilityKey::BootBlocker)
        .map(|r| r.span.clone())
        .collect();

    let health_probes = collect_health_probes(&by_key, diags);
    ResolvedCapabilities {
        by_key,
        boot_blocker_req_spans,
        git_tool_binary,
        health_probes,
    }
}

fn collect_health_probes(
    by_key: &BTreeMap<CapabilityKey, Vec<OwnedCapability>>,
    diags: &mut Vec<Diagnostic>,
) -> Vec<HealthProbeSpec> {
    let mut by_name: BTreeMap<String, Vec<(&OwnedCapability, HealthProbeSpec)>> = BTreeMap::new();
    if let Some(caps) = by_key.get(&CapabilityKey::HealthProbe) {
        for cap in caps {
            if let Capability::HealthProbe { name, unit, socket } = &cap.capability {
                if !is_safe_probe_name(name) {
                    diags.push(
                        Diagnostic::error(
                            "E_INVALID_HEALTH_PROBE",
                            format!("invalid health probe name '{name}'"),
                        )
                        .with_span(cap.span.clone()),
                    );
                    continue;
                }
                by_name.entry(name.clone()).or_default().push((
                    cap,
                    HealthProbeSpec {
                        name: name.clone(),
                        unit: unit.clone(),
                        socket: socket.clone(),
                    },
                ));
            }
        }
    }

    let mut probes = Vec::new();
    for (name, entries) in by_name {
        if entries.len() > 1 {
            let owners: Vec<&str> = entries.iter().map(|(c, _)| c.owner.as_str()).collect();
            diags.push(
                Diagnostic::error(
                    "E_DUPLICATE_HEALTH_PROBE",
                    format!(
                        "health probe '{name}' provided {} times (owners: {})",
                        entries.len(),
                        owners.join(", ")
                    ),
                )
                .with_spans(entries.iter().map(|(c, _)| c.span.clone())),
            );
        } else if let Some((_, spec)) = entries.into_iter().next() {
            probes.push(spec);
        }
    }
    probes
}

fn link_resources(
    facts: &HostFacts<'_>,
    contributions: &[Contribution],
    resolved: &ResolvedCapabilities,
    diags: &mut Vec<Diagnostic>,
) -> (BTreeMap<ResourceId, OwnedResource>, Vec<String>) {
    let mut buckets: BTreeMap<ResourceId, Vec<OwnedResource>> = BTreeMap::new();
    let mut overrides: Vec<OverrideSpec> = Vec::new();

    for c in contributions {
        for res in &c.resources {
            let canonical_id = res.body.canonical_id();
            if res.id != canonical_id {
                diags.push(
                    Diagnostic::error(
                        "E_RESOURCE_ID_MISMATCH",
                        format!(
                            "resource declared with id '{}' does not match canonical body id '{canonical_id}'",
                            res.id
                        ),
                    )
                    .with_span(res.span.clone()),
                );
            }
            let mut normalized = res.clone();
            normalized.id = canonical_id.clone();
            buckets.entry(canonical_id).or_default().push(normalized);
        }
        overrides.extend(c.overrides.iter().cloned());
    }

    let mut resources = BTreeMap::new();
    for (id, mut list) in buckets {
        list.sort_by(|a, b| (&a.owner, &a.span).cmp(&(&b.owner, &b.span)));
        if list.len() > 1 {
            let owners: Vec<&str> = list.iter().map(|r| r.owner.as_str()).collect();
            diags.push(
                Diagnostic::error(
                    "E_DUPLICATE_RESOURCE",
                    format!(
                        "single-owner resource '{id}' declared {} times (owners: {})",
                        list.len(),
                        owners.join(", ")
                    ),
                )
                .with_spans(list.iter().map(|r| r.span.clone())),
            );
        }
        if let Some(first) = list.into_iter().next() {
            resources.insert(id, first);
        }
    }

    apply_overrides(&mut resources, overrides, diags);
    let boot_blockers = enforce_boot_blocker_bijection(&resources, resolved, diags);
    synthesize_extension_files(
        facts,
        &mut resources,
        &boot_blockers,
        &resolved.health_probes,
        diags,
    );

    (resources, boot_blockers)
}

fn apply_overrides(
    resources: &mut BTreeMap<ResourceId, OwnedResource>,
    mut overrides: Vec<OverrideSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    overrides.sort_by(|a, b| {
        (&a.target, a.patch.field_key(), &a.owner, &a.span).cmp(&(
            &b.target,
            b.patch.field_key(),
            &b.owner,
            &b.span,
        ))
    });

    let mut by_target_field: BTreeMap<(ResourceId, &'static str), Vec<OverrideSpec>> =
        BTreeMap::new();
    for ov in overrides {
        by_target_field
            .entry((ov.target.clone(), ov.patch.field_key()))
            .or_default()
            .push(ov);
    }

    for ((target, field), list) in by_target_field {
        if list.len() > 1 {
            let owners: Vec<&str> = list.iter().map(|o| o.owner.as_str()).collect();
            diags.push(
                Diagnostic::error(
                    "E_CONFLICTING_OVERRIDE",
                    format!(
                        "conflicting overrides on '{target}' field '{field}' (owners: {})",
                        owners.join(", ")
                    ),
                )
                .with_spans(list.iter().map(|o| o.span.clone())),
            );
            continue;
        }
        let ov = &list[0];
        let Some(existing) = resources.get_mut(&ov.target) else {
            diags.push(
                Diagnostic::error(
                    "E_OVERRIDE_MISSING_TARGET",
                    format!(
                        "override by '{}' targets missing resource '{}'",
                        ov.owner, ov.target
                    ),
                )
                .with_span(ov.span.clone()),
            );
            continue;
        };
        if existing.owner != ov.expected_owner {
            diags.push(
                Diagnostic::error(
                    "E_OVERRIDE_OWNER_MISMATCH",
                    format!(
                        "override by '{}' expected owner '{}' for '{}', actual owner is '{}'",
                        ov.owner, ov.expected_owner, ov.target, existing.owner
                    ),
                )
                .with_spans([ov.span.clone(), existing.span.clone()]),
            );
            continue;
        }
        match (&mut existing.body, &ov.patch) {
            (ResourceBody::Unit(u), OverridePatch::SetUnitStopTimeout(secs)) => {
                u.timeout_stop_secs = Some(*secs);
            }
            (ResourceBody::Unit(u), OverridePatch::SetUnitAbortTimeout(secs)) => {
                u.timeout_abort_secs = Some(*secs);
            }
            (ResourceBody::Unit(u), OverridePatch::SetUnitMessage(msg)) => {
                u.message = Some(msg.clone());
            }
            _ => {
                diags.push(
                    Diagnostic::error(
                        "E_OVERRIDE_TYPE_MISMATCH",
                        format!(
                            "override patch '{}' does not match resource type of '{}'",
                            ov.patch.field_key(),
                            ov.target
                        ),
                    )
                    .with_spans([ov.span.clone(), existing.span.clone()]),
                );
            }
        }
    }
}

fn enforce_boot_blocker_bijection(
    resources: &BTreeMap<ResourceId, OwnedResource>,
    resolved: &ResolvedCapabilities,
    diags: &mut Vec<Diagnostic>,
) -> Vec<String> {
    let mut runner_units: BTreeMap<String, &OwnedResource> = BTreeMap::new();
    for res in resources.values() {
        if let ResourceBody::Unit(u) = &res.body
            && u.is_runner
        {
            runner_units.insert(u.name.clone(), res);
        }
    }

    let mut blockers_by_unit: BTreeMap<String, Vec<&OwnedCapability>> = BTreeMap::new();
    if let Some(caps) = resolved.by_key.get(&CapabilityKey::BootBlocker) {
        for cap in caps {
            if let Capability::BootBlockerRunnerWorker { unit, runner_name } = &cap.capability {
                let expected_unit = format!("{runner_name}.service");
                if *unit != expected_unit {
                    diags.push(
                        Diagnostic::error(
                            "E_BOOT_BLOCKER_MISMATCH",
                            format!(
                                "BootBlocker runner_name '{runner_name}' expects unit '{expected_unit}', got '{unit}'"
                            ),
                        )
                        .with_span(cap.span.clone()),
                    );
                }
                blockers_by_unit.entry(unit.clone()).or_default().push(cap);
            }
        }
    }

    for (unit_name, res) in &runner_units {
        if !blockers_by_unit.contains_key(unit_name) {
            let mut spans = vec![res.span.clone()];
            spans.extend(resolved.boot_blocker_req_spans.iter().cloned());
            diags.push(
                Diagnostic::error(
                    "E_BOOT_BLOCKER_MISSING",
                    format!(
                        "runner unit '{unit_name}' has no matching BootBlocker::RunnerWorker capability"
                    ),
                )
                .with_spans(spans),
            );
        }
    }

    for (unit_name, caps) in &blockers_by_unit {
        if caps.len() > 1 {
            let owners: Vec<&str> = caps.iter().map(|c| c.owner.as_str()).collect();
            diags.push(
                Diagnostic::error(
                    "E_BOOT_BLOCKER_DUPLICATE",
                    format!(
                        "duplicate BootBlocker::RunnerWorker capability for '{unit_name}' ({} entries, owners: {})",
                        caps.len(),
                        owners.join(", ")
                    ),
                )
                .with_spans(caps.iter().map(|c| c.span.clone())),
            );
        }
        if !runner_units.contains_key(unit_name) {
            for cap in caps {
                let mut spans = vec![cap.span.clone()];
                spans.extend(resolved.boot_blocker_req_spans.iter().cloned());
                diags.push(
                    Diagnostic::error(
                        "E_BOOT_BLOCKER_ORPHAN",
                        format!(
                            "orphaned BootBlocker::RunnerWorker references nonexistent runner unit '{unit_name}'"
                        ),
                    )
                    .with_spans(spans),
                );
            }
        }
    }

    runner_units.keys().cloned().collect()
}

fn synthesize_extension_files(
    facts: &HostFacts<'_>,
    resources: &mut BTreeMap<ResourceId, OwnedResource>,
    boot_blockers: &[String],
    health_probes: &[HealthProbeSpec],
    diags: &mut Vec<Diagnostic>,
) {
    let boot_id = ResourceId::EtcFile(boot_inv::BOOT_JSON_ETC_PATH.into());
    let boot_span =
        facts
            .source_map
            .span_for("host", Some(boot_inv::OWNER), Some("synthesized boot.json"));
    match boot_inv::synthesize_boot_json(
        boot_blockers,
        facts.manifest.deploy.network_probe.as_ref(),
    ) {
        Ok(content) => insert_synthesized_etc(
            resources,
            boot_id,
            boot_inv::OWNER,
            boot_span,
            boot_inv::BOOT_JSON_ETC_PATH,
            content,
            diags,
        ),
        Err(err) => diags.push(
            Diagnostic::error(
                "E_SYNTH_BOOT_JSON",
                format!("boot.json synthesis failed: {err}"),
            )
            .with_span(boot_span),
        ),
    }

    for probe in health_probes {
        let etc_path = format!("{}/{}.json", health::HEALTH_DIR_PREFIX, probe.name);
        let probe_id = ResourceId::EtcFile(etc_path.clone());
        let probe_span = facts.source_map.span_for(
            "host",
            Some(health::OWNER),
            Some(&format!("synthesized health probe '{}'", probe.name)),
        );
        match health::synthesize_health_probe_json(probe) {
            Ok(content) => insert_synthesized_etc(
                resources,
                probe_id,
                health::OWNER,
                probe_span,
                &etc_path,
                content,
                diags,
            ),
            Err(err) => diags.push(
                Diagnostic::error(
                    "E_SYNTH_HEALTH_JSON",
                    format!("health probe '{}' synthesis failed: {err}", probe.name),
                )
                .with_span(probe_span),
            ),
        }
    }
}

fn insert_synthesized_etc(
    resources: &mut BTreeMap<ResourceId, OwnedResource>,
    id: ResourceId,
    owner: &str,
    span: Span,
    etc_path: &str,
    content: String,
    diags: &mut Vec<Diagnostic>,
) {
    if let Some(existing) = resources.get(&id) {
        diags.push(
            Diagnostic::error(
                "E_DUPLICATE_RESOURCE",
                format!(
                    "single-owner resource '{id}' conflicts between '{}' and synthesized '{}'",
                    existing.owner, owner
                ),
            )
            .with_spans([existing.span.clone(), span]),
        );
        return;
    }
    resources.insert(
        id.clone(),
        OwnedResource {
            id,
            owner: owner.into(),
            span,
            body: ResourceBody::EtcFile(EtcFileSpec {
                path: etc_path.into(),
                mode: 0o644,
                content,
                boot_critical: false,
            }),
        },
    );
}

fn is_valid_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn is_valid_machine_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_safe_probe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn sort_diagnostics(diags: &mut [Diagnostic]) {
    for d in diags.iter_mut() {
        d.sanitize();
        d.spans.sort();
    }
    diags.sort_by(|a, b| (&a.code, &a.message, &a.spans).cmp(&(&b.code, &b.message, &b.spans)));
}
