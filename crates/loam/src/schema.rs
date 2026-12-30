use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
}

impl HostManifest {
    pub fn from_toml_str(src: &str) -> Result<Self, String> {
        toml::from_str(src).map_err(|e| e.to_string())
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let src = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Self::from_toml_str(&src)
    }

    pub fn validate_basic(&self) -> Vec<Diagnostic> {
        let mut diags = Vec::new();
        if self.schema != SUPPORTED_SCHEMA {
            diags.push(Diagnostic {
                code: "E_SCHEMA_VERSION",
                message: format!(
                    "unsupported schema version {}, expected {SUPPORTED_SCHEMA}",
                    self.schema
                ),
            });
        }
        if self.host.target != CANONICAL_TARGET {
            diags.push(Diagnostic {
                code: "E_UNSUPPORTED_TARGET",
                message: format!(
                    "unsupported target '{}', expected '{CANONICAL_TARGET}'",
                    self.host.target
                ),
            });
        }
        if self.base.distribution != "arch" {
            diags.push(Diagnostic {
                code: "E_UNSUPPORTED_DISTRO",
                message: format!(
                    "unsupported base distribution '{}', expected 'arch'",
                    self.base.distribution
                ),
            });
        }

        self.validate_accounts(&mut diags);
        self.validate_runners_and_apps(&mut diags);
        diags
    }

    fn validate_accounts(&self, diags: &mut Vec<Diagnostic>) {
        let mut seen_gids = BTreeSet::new();
        for (group, &gid) in &self.accounts.groups {
            if gid <= VENDOR_MAX_SYSTEM_ID {
                diags.push(Diagnostic {
                    code: "E_GID_VENDOR_OVERLAP",
                    message: format!(
                        "group '{group}' gid {gid} overlaps vendor dynamic range (<= {VENDOR_MAX_SYSTEM_ID})"
                    ),
                });
            }
            if !seen_gids.insert(gid) {
                diags.push(Diagnostic {
                    code: "E_DUPLICATE_GID",
                    message: format!("duplicate gid {gid} on group '{group}'"),
                });
            }
        }

        let mut seen_uids = BTreeSet::new();
        for (user, spec) in &self.accounts.users {
            if spec.uid <= VENDOR_MAX_SYSTEM_ID {
                diags.push(Diagnostic {
                    code: "E_UID_VENDOR_OVERLAP",
                    message: format!(
                        "user '{user}' uid {} overlaps vendor dynamic range (<= {VENDOR_MAX_SYSTEM_ID})",
                        spec.uid
                    ),
                });
            }
            if !seen_uids.insert(spec.uid) {
                diags.push(Diagnostic {
                    code: "E_DUPLICATE_UID",
                    message: format!("duplicate uid {} on user '{user}'", spec.uid),
                });
            }
            if !seen_gids.contains(&spec.gid) {
                diags.push(Diagnostic {
                    code: "E_UNKNOWN_GID",
                    message: format!("user '{user}' references undeclared gid {}", spec.gid),
                });
            }
        }
    }

    fn validate_runners_and_apps(&self, diags: &mut Vec<Diagnostic>) {
        let mut seen_runners = BTreeSet::new();
        for runner in &self.runners {
            if !seen_runners.insert(runner.name.as_str()) {
                diags.push(Diagnostic {
                    code: "E_DUPLICATE_RUNNER",
                    message: format!("duplicate runner '{}'", runner.name),
                });
            }
            if !self.accounts.users.contains_key(&runner.user) {
                diags.push(Diagnostic {
                    code: "E_RUNNER_UNKNOWN_USER",
                    message: format!(
                        "runner '{}' references undeclared user '{}'",
                        runner.name, runner.user
                    ),
                });
            }
        }

        for (app_name, spec) in &self.apps {
            if let Err(err) =
                loam_core::app_ref::validate_confined_rel_path(&spec.binary, "apps.binary")
            {
                diags.push(Diagnostic {
                    code: "E_INVALID_APP_BINARY",
                    message: format!("app '{app_name}' invalid binary '{}': {err}", spec.binary),
                });
            }
        }

        if let Some(svc) = &self.modules.app_service
            && !self.apps.contains_key(&svc.app)
        {
            diags.push(Diagnostic {
                code: "E_UNKNOWN_APP",
                message: format!(
                    "modules.app_service references undeclared app '{}'",
                    svc.app
                ),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M1_FIXTURE: &str = include_str!("../../../fixtures/m1-host.toml");

    #[test]
    fn m1_fixture_parses_and_validates() {
        let manifest = HostManifest::from_toml_str(M1_FIXTURE).expect("valid m1 fixture");
        let diags = manifest.validate_basic();
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
        assert_eq!(manifest.runners.len(), 6);
    }

    #[test]
    fn unknown_toml_field_rejected() {
        let bad = format!("{M1_FIXTURE}\nextra_bogus_field = true\n");
        let err = HostManifest::from_toml_str(&bad).expect_err("must reject unknown field");
        assert!(err.contains("unknown field"), "unexpected error: {err}");
    }

    #[test]
    fn vendor_uid_overlap_rejected() {
        let bad = M1_FIXTURE.replace("uid = 2001", "uid = 990");
        let manifest = HostManifest::from_toml_str(&bad).expect("parses");
        let diags = manifest.validate_basic();
        assert!(
            diags.iter().any(|d| d.code == "E_UID_VENDOR_OVERLAP"),
            "expected E_UID_VENDOR_OVERLAP, got {diags:?}"
        );
    }

    #[test]
    fn app_binary_traversal_and_unknown_app_rejected() {
        let bad_bin = M1_FIXTURE.replace("bin/m1-probe-svc", "../escape/bin/svc");
        let diags = HostManifest::from_toml_str(&bad_bin)
            .expect("parses")
            .validate_basic();
        assert!(
            diags.iter().any(|d| d.code == "E_INVALID_APP_BINARY"),
            "expected E_INVALID_APP_BINARY, got {diags:?}"
        );

        let bad_ref = M1_FIXTURE.replace("app = \"m1-probe\"", "app = \"nonexistent\"");
        let diags = HostManifest::from_toml_str(&bad_ref)
            .expect("parses")
            .validate_basic();
        assert!(
            diags.iter().any(|d| d.code == "E_UNKNOWN_APP"),
            "expected E_UNKNOWN_APP, got {diags:?}"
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
