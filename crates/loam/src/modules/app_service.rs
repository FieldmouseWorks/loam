use loam_core::app_ref::AppRef;

use crate::diag::Diagnostic;
use crate::ir::{
    Capability, Contribution, HostFacts, OwnedCapability, OwnedResource, ResourceBody, ResourceId,
    RestartPolicy, UnitExec, UnitKind, UnitRelations, UnitSpec,
};

pub const OWNER: &str = "app_service";
pub const UNIT_NAME: &str = "m1-probe.service";
pub const PROBE_NAME: &str = "m1-probe";

pub fn declare(facts: &HostFacts<'_>) -> Result<Contribution, Vec<Diagnostic>> {
    let mut out = Contribution::new(OWNER);
    let Some(opts) = &facts.manifest.modules.app_service else {
        return Ok(out);
    };
    if !opts.enabled {
        return Ok(out);
    }

    let mut diags = Vec::new();
    let timeout_span = facts.source_map.span_for(
        "modules.app_service.stop_timeout",
        Some(OWNER),
        Some("stop_timeout"),
    );
    let timeout_stop_secs = match parse_timeout_seconds(&opts.stop_timeout) {
        Ok(val) => val,
        Err(msg) => {
            diags.push(Diagnostic::error("E_INVALID_DURATION", msg).with_span(timeout_span));
            None
        }
    };

    let Some(app_spec) = facts.manifest.apps.get(&opts.app) else {
        diags.push(
            Diagnostic::error(
                "E_UNKNOWN_APP",
                format!(
                    "modules.app_service references undeclared app '{}'",
                    opts.app
                ),
            )
            .with_span(facts.source_map.span_for(
                "modules.app_service.app",
                Some(OWNER),
                Some("unknown app reference"),
            )),
        );
        return Err(diags);
    };

    if !diags.is_empty() {
        return Err(diags);
    }

    let svc_span =
        facts
            .source_map
            .span_for("modules.app_service", Some(OWNER), Some("m1-probe.service"));
    let app_ref = AppRef {
        app: opts.app.clone(),
        rel_path: app_spec.binary.clone(),
    };

    out.resources.push(OwnedResource {
        id: ResourceId::Unit(UNIT_NAME.into()),
        owner: OWNER.into(),
        span: svc_span.clone(),
        body: ResourceBody::Unit(UnitSpec {
            name: UNIT_NAME.into(),
            description: "Loam M1 Probe Service".into(),
            kind: UnitKind::Simple,
            restart_policy: RestartPolicy::RestartOnChange,
            exec: UnitExec::AppRef {
                app_ref,
                args: vec![
                    "--socket".into(),
                    opts.socket.clone(),
                    "--message".into(),
                    opts.message.clone(),
                ],
            },
            timeout_stop_secs,
            timeout_abort_secs: timeout_stop_secs,
            timeout_start_secs: None,
            remain_after_exit: false,
            runtime_directory: Some("m1-probe".into()),
            user: None,
            inert: false,
            is_runner: false,
            socket: Some(opts.socket.clone()),
            message: Some(opts.message.clone()),
            relations: Box::new(UnitRelations {
                wanted_by: vec!["multi-user.target".into()],
                after: vec!["local-fs.target".into()],
                ..UnitRelations::default()
            }),
        }),
    });

    out.provides.push(OwnedCapability {
        owner: OWNER.into(),
        span: svc_span,
        capability: Capability::HealthProbe {
            name: PROBE_NAME.into(),
            unit: UNIT_NAME.into(),
            socket: opts.socket.clone(),
        },
    });

    Ok(out)
}

/// Parses a duration string into `Option<u64>` seconds:
/// `"infinity"` maps to `Ok(None)` so Phase 5 IR policy rejects unbounded
/// timeouts with `E_UNBOUNDED_STOP_TIMEOUT`, while `<digits>s` maps to
/// `Ok(Some(n))` for range checking. Malformed strings return `Err`.
fn parse_timeout_seconds(raw: &str) -> Result<Option<u64>, String> {
    if raw == "infinity" {
        return Ok(None);
    }
    let Some(digits) = raw.strip_suffix('s') else {
        return Err(format!(
            "stop_timeout '{raw}' must be finite seconds (e.g. '15s')"
        ));
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid stop_timeout '{raw}'"));
    }
    let secs: u64 = digits
        .parse()
        .map_err(|_| format!("stop_timeout '{raw}' overflows u64"))?;
    Ok(Some(secs))
}
