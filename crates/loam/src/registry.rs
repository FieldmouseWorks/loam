use crate::diag::Diagnostic;
use crate::ir::{Contribution, HostFacts};
use crate::modules;

/// Static typed module adapter descriptor (`Send + Sync`, zero dynamic plugin
/// ABI, zero `&mut HostIr`).
#[derive(Clone, Copy)]
pub struct ModuleDescriptor {
    pub name: &'static str,
    pub declare: fn(&HostFacts<'_>) -> Result<Contribution, Vec<Diagnostic>>,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ModuleDescriptor>();
};

pub const STATIC_MODULES: &[ModuleDescriptor] = &[
    ModuleDescriptor {
        name: modules::base_policy::OWNER,
        declare: modules::base_policy::declare,
    },
    ModuleDescriptor {
        name: modules::runners::OWNER,
        declare: modules::runners::declare,
    },
    ModuleDescriptor {
        name: modules::boot_inv::OWNER,
        declare: modules::boot_inv::declare,
    },
    ModuleDescriptor {
        name: modules::health::OWNER,
        declare: modules::health::declare,
    },
    ModuleDescriptor {
        name: modules::app_service::OWNER,
        declare: modules::app_service::declare,
    },
];

pub fn declare_all(facts: &HostFacts<'_>) -> Result<Vec<Contribution>, Vec<Diagnostic>> {
    let default_order: Vec<usize> = (0..STATIC_MODULES.len()).collect();
    declare_in_order(facts, &default_order)
}

/// Runs the static typed modules in an explicit permutation order to prove
/// declaration-order independence (`CANON.md` §4 / `E4`).
pub fn declare_in_order(
    facts: &HostFacts<'_>,
    order: &[usize],
) -> Result<Vec<Contribution>, Vec<Diagnostic>> {
    let mut contributions = Vec::with_capacity(order.len());
    let mut diags = Vec::new();

    for &idx in order {
        let Some(module) = STATIC_MODULES.get(idx) else {
            diags.push(Diagnostic::error(
                "E_INTERNAL_MODULE_INDEX",
                format!("module permutation index {idx} out of bounds"),
            ));
            continue;
        };
        match (module.declare)(facts) {
            Ok(contrib) => contributions.push(contrib),
            Err(mut errs) => diags.append(&mut errs),
        }
    }

    if diags.is_empty() {
        Ok(contributions)
    } else {
        Err(diags)
    }
}
