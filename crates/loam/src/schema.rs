use std::collections::BTreeMap;
use std::path::Path;

use loam_core::boot_trial::NetworkProbeSpec;
use serde::{Deserialize, Serialize};

pub const SUPPORTED_SCHEMA: u32 = 1;
pub const CANONICAL_TARGET: &str = "x86_64-linux-gnu";
pub const VENDOR_MAX_SYSTEM_ID: u32 = 999;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostManifest {
    pub schema: u32,
    pub host: HostSection,
    pub base: BaseSection,
    pub deploy: DeploySection,
    pub accounts: AccountsSection,
    #[serde(default)]
    pub apps: BTreeMap<String, AppSpec>,
    #[serde(default)]
    pub modules: ModulesSection,
    #[serde(default, rename = "runner")]
    pub runners: Vec<RunnerSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostSection {
    pub name: String,
    pub target: String,
    pub timezone: String,
    pub machine_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BaseSection {
    pub distribution: String,
    pub kernel_package: String,
    pub vendor_units_baseline: String,
    pub packages: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeploySection {
    pub confirm_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_probe: Option<NetworkProbeSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccountsSection {
    #[serde(default)]
    pub groups: BTreeMap<String, u32>,
    #[serde(default)]
    pub users: BTreeMap<String, UserSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UserSpec {
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub login: bool,
    #[serde(default)]
    pub system: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppSpec {
    pub source: String,
    pub binary: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModulesSection {
    #[serde(default)]
    pub app_service: Option<AppServiceOptions>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppServiceOptions {
    pub enabled: bool,
    pub app: String,
    pub socket: String,
    pub message: String,
    pub stop_timeout: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunnerSpec {
    pub name: String,
    pub user: String,
    pub repository: String,
    #[serde(default)]
    pub inert: bool,
}

impl HostManifest {
    pub fn from_toml_str(src: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(src)
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let src = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Self::from_toml_str(&src).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M1_FIXTURE: &str = include_str!("../../../fixtures/m1-host.toml");

    #[test]
    fn m1_fixture_parses_cleanly() {
        let manifest = HostManifest::from_toml_str(M1_FIXTURE).expect("valid m1 fixture");
        assert_eq!(manifest.runners.len(), 6);
        assert_eq!(manifest.host.target, CANONICAL_TARGET);
    }

    #[test]
    fn unknown_toml_field_rejected() {
        let bad = format!("{M1_FIXTURE}\nextra_bogus_field = true\n");
        let err = HostManifest::from_toml_str(&bad).expect_err("must reject unknown field");
        assert!(
            err.to_string().contains("unknown field"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn vendor_units_fixture_parses_and_validates() {
        let raw = include_str!("../../../fixtures/vendor-units.lock.toml");
        let baseline: loam_core::vendor_units::VendorUnitsBaseline =
            toml::from_str(raw).expect("vendor-units.lock.toml must parse");
        baseline.validate().expect("vendor baseline must validate");
        assert!(baseline.files.len() >= 400);
        assert!(baseline.symlinks.len() >= 100);
    }
}
