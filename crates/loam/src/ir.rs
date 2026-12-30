use std::collections::{BTreeMap, BTreeSet};

use loam_core::app_ref::AppRef;
use serde::{Deserialize, Serialize};

use crate::diag::{SourceMap, Span};
use crate::schema::{AppSpec, HostManifest};

/// Immutable host facts passed into every pure module `declare` function.
/// Modules never receive `&mut HostIr` and never perform ambient I/O.
#[derive(Debug, Clone)]
pub struct HostFacts<'a> {
    pub manifest: &'a HostManifest,
    pub source_map: &'a SourceMap,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum ResourceId {
    Unit(String),
    EtcFile(String),
    StateContract(String),
    FirewallPort { proto: String, port: u16 },
    AccountGroup(String),
    AccountUser(String),
}

impl std::fmt::Display for ResourceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unit(name) => write!(f, "unit:{name}"),
            Self::EtcFile(path) => write!(f, "etc:{path}"),
            Self::StateContract(path) => write!(f, "state:{path}"),
            Self::FirewallPort { proto, port } => write!(f, "port:{proto}/{port}"),
            Self::AccountGroup(name) => write!(f, "group:{name}"),
            Self::AccountUser(name) => write!(f, "user:{name}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnitKind {
    Simple,
    Oneshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    RestartOnChange,
    NeverRestartLive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnitExec {
    AppRef { app_ref: AppRef, args: Vec<String> },
    Static { program: String, args: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitSpec {
    pub name: String,
    pub description: String,
    pub kind: UnitKind,
    pub restart_policy: RestartPolicy,
    pub exec: UnitExec,
    pub timeout_stop_secs: Option<u64>,
    pub timeout_abort_secs: Option<u64>,
    pub timeout_start_secs: Option<u64>,
    pub remain_after_exit: bool,
    pub runtime_directory: Option<String>,
    pub user: Option<String>,
    pub inert: bool,
    pub is_runner: bool,
    pub socket: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtcFileSpec {
    pub path: String,
    pub mode: u32,
    pub content: String,
    pub boot_critical: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateContractSpec {
    pub path: String,
    pub owner_user: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub reads: BTreeSet<u32>,
    pub may_write: BTreeSet<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallPortSpec {
    pub proto: String,
    pub port: u16,
    pub declared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountGroupSpec {
    pub name: String,
    pub gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountUserSpec {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: Option<String>,
    pub login: bool,
    pub system: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResourceBody {
    Unit(UnitSpec),
    EtcFile(EtcFileSpec),
    StateContract(StateContractSpec),
    FirewallPort(FirewallPortSpec),
    AccountGroup(AccountGroupSpec),
    AccountUser(AccountUserSpec),
}

impl ResourceBody {
    /// Derives the single canonical `ResourceId` from the resource body so a
    /// forged or mismatched `OwnedResource.id` can never bypass single-owner
    /// conflict detection (`I4`).
    pub fn canonical_id(&self) -> ResourceId {
        match self {
            Self::Unit(u) => ResourceId::Unit(u.name.clone()),
            Self::EtcFile(e) => ResourceId::EtcFile(e.path.clone()),
            Self::StateContract(sc) => ResourceId::StateContract(sc.path.clone()),
            Self::FirewallPort(p) => ResourceId::FirewallPort {
                proto: p.proto.clone(),
                port: p.port,
            },
            Self::AccountGroup(g) => ResourceId::AccountGroup(g.name.clone()),
            Self::AccountUser(u) => ResourceId::AccountUser(u.name.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedResource {
    pub id: ResourceId,
    pub owner: String,
    pub span: Span,
    pub body: ResourceBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverridePatch {
    SetUnitStopTimeout(u64),
    SetUnitAbortTimeout(u64),
    SetUnitMessage(String),
}

impl OverridePatch {
    pub fn field_key(&self) -> &'static str {
        match self {
            Self::SetUnitStopTimeout(_) => "timeout_stop_secs",
            Self::SetUnitAbortTimeout(_) => "timeout_abort_secs",
            Self::SetUnitMessage(_) => "message",
        }
    }
}

/// Explicit typed override naming both target resource ID and expected owner.
/// Missing targets, wrong owners, or conflicting overrides fail compilation (no `mkForce`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideSpec {
    pub target: ResourceId,
    pub expected_owner: String,
    pub owner: String,
    pub span: Span,
    pub patch: OverridePatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKey {
    BootBlocker,
    HealthProbe,
    ToolRefGit,
    TokenBroker,
}

impl std::fmt::Display for CapabilityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BootBlocker => f.write_str("BootBlocker"),
            Self::HealthProbe => f.write_str("HealthProbe"),
            Self::ToolRefGit => f.write_str("ToolRef::Git"),
            Self::TokenBroker => f.write_str("TokenBroker"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Capability {
    BootBlockerRunnerWorker {
        unit: String,
        runner_name: String,
    },
    HealthProbe {
        name: String,
        unit: String,
        socket: String,
    },
    ToolRefGit {
        binary: String,
    },
    TokenBroker {
        socket: String,
    },
}

impl Capability {
    pub fn key(&self) -> CapabilityKey {
        match self {
            Self::BootBlockerRunnerWorker { .. } => CapabilityKey::BootBlocker,
            Self::HealthProbe { .. } => CapabilityKey::HealthProbe,
            Self::ToolRefGit { .. } => CapabilityKey::ToolRefGit,
            Self::TokenBroker { .. } => CapabilityKey::TokenBroker,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedCapability {
    pub owner: String,
    pub span: Span,
    pub capability: Capability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cardinality {
    Singleton,
    Collection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedRequirement {
    pub owner: String,
    pub span: Span,
    pub key: CapabilityKey,
    pub cardinality: Cardinality,
}

/// Pure output of a module's `declare` phase.
#[derive(Debug, Clone, Default)]
pub struct Contribution {
    pub owner: String,
    pub resources: Vec<OwnedResource>,
    pub overrides: Vec<OverrideSpec>,
    pub provides: Vec<OwnedCapability>,
    pub requires: Vec<OwnedRequirement>,
}

impl Contribution {
    pub fn new(owner: impl Into<String>) -> Self {
        Self {
            owner: owner.into(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HealthProbeSpec {
    pub name: String,
    pub unit: String,
    pub socket: String,
}

/// Canonical linked host IR produced after Decode -> Declare -> Resolve -> Link -> Validate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkedHost {
    pub host_name: String,
    pub target: String,
    pub timezone: String,
    pub machine_id: String,
    pub base_distribution: String,
    pub base_kernel_package: String,
    pub base_vendor_units_baseline: String,
    pub base_packages: Vec<String>,
    pub confirm_seconds: u64,
    pub apps: BTreeMap<String, AppSpec>,
    pub resources: BTreeMap<ResourceId, OwnedResource>,
    pub boot_blockers: Vec<String>,
    pub health_probes: Vec<HealthProbeSpec>,
    pub git_tool_binary: Option<String>,
    pub state_contracts: BTreeMap<String, StateContractSpec>,
}
