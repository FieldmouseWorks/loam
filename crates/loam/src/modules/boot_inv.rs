use anyhow::Result;
use loam_core::boot_trial::{BOOT_INVENTORY_FORMAT, BootInventory, NetworkProbeSpec};
use loam_core::jcs::to_jcs_bytes;

use crate::diag::Diagnostic;
use crate::ir::{CapabilityKey, Cardinality, Contribution, HostFacts, OwnedRequirement};

pub const OWNER: &str = "boot_inv";
pub const BOOT_JSON_ETC_PATH: &str = "/etc/loam/boot.json";

pub fn declare(facts: &HostFacts<'_>) -> Result<Contribution, Vec<Diagnostic>> {
    let mut out = Contribution::new(OWNER);
    out.requires.push(OwnedRequirement {
        owner: OWNER.into(),
        span: facts.source_map.span_for(
            "host",
            Some(OWNER),
            Some("boot inventory requires BootBlocker collection"),
        ),
        key: CapabilityKey::BootBlocker,
        cardinality: Cardinality::Collection,
    });
    Ok(out)
}

pub fn synthesize_boot_json(
    sorted_blockers: &[String],
    network_probe: Option<&NetworkProbeSpec>,
) -> Result<String> {
    let inv = BootInventory {
        format: BOOT_INVENTORY_FORMAT,
        runners: sorted_blockers.to_vec(),
        network_probe: network_probe.cloned(),
    };
    inv.validate()?;
    let bytes = to_jcs_bytes(&inv)?;
    Ok(String::from_utf8(bytes)?)
}
