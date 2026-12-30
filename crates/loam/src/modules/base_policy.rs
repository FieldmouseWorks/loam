use std::collections::BTreeSet;

use crate::diag::Diagnostic;
use crate::ir::{
    AccountGroupSpec, AccountUserSpec, Capability, CapabilityKey, Cardinality, Contribution,
    HostFacts, OwnedCapability, OwnedRequirement, OwnedResource, ResourceBody, ResourceId,
    StateContractSpec,
};

pub const OWNER: &str = "base_policy";

pub fn declare(facts: &HostFacts<'_>) -> Result<Contribution, Vec<Diagnostic>> {
    let mut out = Contribution::new(OWNER);

    for (name, &gid) in &facts.manifest.accounts.groups {
        let span = facts.source_map.span_for(
            &format!("accounts.groups.{name}"),
            Some(OWNER),
            Some(&format!("group '{name}'")),
        );
        out.resources.push(OwnedResource {
            id: ResourceId::AccountGroup(name.clone()),
            owner: OWNER.into(),
            span,
            body: ResourceBody::AccountGroup(AccountGroupSpec {
                name: name.clone(),
                gid,
            }),
        });
    }

    let mut v1 = BTreeSet::new();
    v1.insert(1u32);

    out.resources.push(OwnedResource {
        id: ResourceId::StateContract("/persist/var/lib/loam".into()),
        owner: OWNER.into(),
        span: facts.source_map.span_for(
            "host",
            Some(OWNER),
            Some("loam deployment state contract"),
        ),
        body: ResourceBody::StateContract(StateContractSpec {
            path: "/persist/var/lib/loam".into(),
            owner_user: "root".into(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            reads: v1.clone(),
            may_write: v1.clone(),
        }),
    });

    for (name, spec) in &facts.manifest.accounts.users {
        let span = facts.source_map.span_for(
            &format!("accounts.users.{name}"),
            Some(OWNER),
            Some(&format!("user '{name}'")),
        );
        out.resources.push(OwnedResource {
            id: ResourceId::AccountUser(name.clone()),
            owner: OWNER.into(),
            span: span.clone(),
            body: ResourceBody::AccountUser(AccountUserSpec {
                name: name.clone(),
                uid: spec.uid,
                gid: spec.gid,
                home: spec.home.clone(),
                shell: spec.shell.clone(),
                login: spec.login,
                system: spec.system,
                plaintext_password: None,
            }),
        });
        out.resources.push(OwnedResource {
            id: ResourceId::StateContract(spec.home.clone()),
            owner: OWNER.into(),
            span,
            body: ResourceBody::StateContract(StateContractSpec {
                path: spec.home.clone(),
                owner_user: name.clone(),
                uid: spec.uid,
                gid: spec.gid,
                mode: 0o750,
                reads: v1.clone(),
                may_write: v1.clone(),
            }),
        });
    }

    let pkg_span =
        facts
            .source_map
            .span_for("base.packages", Some(OWNER), Some("ToolRef::Git provider"));
    if facts.manifest.base.packages.iter().any(|p| p == "git") {
        out.provides.push(OwnedCapability {
            owner: OWNER.into(),
            span: pkg_span.clone(),
            capability: Capability::ToolRefGit {
                binary: "/usr/bin/git".into(),
            },
        });
    }
    out.requires.push(OwnedRequirement {
        owner: OWNER.into(),
        span: pkg_span,
        key: CapabilityKey::ToolRefGit,
        cardinality: Cardinality::Singleton,
    });

    Ok(out)
}
