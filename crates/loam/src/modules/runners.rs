use crate::diag::Diagnostic;
use crate::ir::{
    Capability, Contribution, HostFacts, OwnedCapability, OwnedResource, ResourceBody, ResourceId,
    RestartPolicy, UnitExec, UnitKind, UnitSpec,
};

pub const OWNER: &str = "runners";

pub fn declare(facts: &HostFacts<'_>) -> Result<Contribution, Vec<Diagnostic>> {
    let mut out = Contribution::new(OWNER);

    for (idx, runner) in facts.manifest.runners.iter().enumerate() {
        let unit_name = format!("{}.service", runner.name);
        let span = facts.source_map.span_for(
            &format!("runner[{idx}]"),
            Some(OWNER),
            Some(&format!("runner '{}'", runner.name)),
        );

        out.resources.push(OwnedResource {
            id: ResourceId::Unit(unit_name.clone()),
            owner: OWNER.into(),
            span: span.clone(),
            body: ResourceBody::Unit(UnitSpec {
                name: unit_name.clone(),
                description: format!("Actions runner {} ({})", runner.name, runner.repository),
                kind: UnitKind::Simple,
                restart_policy: RestartPolicy::NeverRestartLive,
                exec: UnitExec::Static {
                    program: "/usr/bin/true".into(),
                    args: Vec::new(),
                },
                timeout_stop_secs: Some(30),
                timeout_abort_secs: Some(30),
                timeout_start_secs: None,
                remain_after_exit: false,
                runtime_directory: None,
                user: Some(runner.user.clone()),
                inert: runner.inert,
                is_runner: true,
                socket: None,
                message: None,
                relations: Box::default(),
            }),
        });

        out.provides.push(OwnedCapability {
            owner: OWNER.into(),
            span,
            capability: Capability::BootBlockerRunnerWorker {
                unit: unit_name,
                runner_name: runner.name.clone(),
            },
        });
    }

    Ok(out)
}
