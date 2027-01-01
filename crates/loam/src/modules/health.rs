use anyhow::Result;
use loam_core::boot_trial::{HEALTH_PROBE_INVENTORY_FORMAT, HealthProbeInventory};
use loam_core::jcs::to_jcs_bytes;

use crate::diag::Diagnostic;
use crate::ir::{
    CapabilityKey, Cardinality, Contribution, HealthProbeSpec, HostFacts, OwnedRequirement,
};

pub const OWNER: &str = "health";
pub const HEALTH_DIR_PREFIX: &str = "/etc/loam/health.d";

pub fn declare(facts: &HostFacts<'_>) -> Result<Contribution, Vec<Diagnostic>> {
    let mut out = Contribution::new(OWNER);
    out.requires.push(OwnedRequirement {
        owner: OWNER.into(),
        span: facts.source_map.span_for(
            "host",
            Some(OWNER),
            Some("health module requires HealthProbe collection"),
        ),
        key: CapabilityKey::HealthProbe,
        cardinality: Cardinality::Collection,
    });
    Ok(out)
}

pub fn synthesize_health_probe_json(probe: &HealthProbeSpec) -> Result<String> {
    let inv = HealthProbeInventory {
        format: HEALTH_PROBE_INVENTORY_FORMAT,
        name: probe.name.clone(),
        unit: probe.unit.clone(),
        socket: probe.socket.clone(),
    };
    inv.validate()?;
    let bytes = to_jcs_bytes(&inv)?;
    Ok(String::from_utf8(bytes)?)
}
