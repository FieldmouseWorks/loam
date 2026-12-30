//! Direct peer-to-peer blocking `zbus` client for systemd PID 1 on
//! `unix:path=/run/systemd/private` (UID 0 `SO_PEERCRED` EXTERNAL auth,
//! `M2_SPEC.md` §6.4). Bypasses `dbus-broker.service` so early-boot
//! verification (`loam-boot-verify.service`, `Before=multi-user.target`) never
//! deadlocks on broker startup.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use zbus::blocking::Connection;
use zbus::blocking::connection::Builder;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};

use crate::p2p_socket::{P2pTelemetry, connect_systemd_private};

const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const SYSTEMD_UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SYSTEMD_SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const SYSTEMD_SOCKET_IFACE: &str = "org.freedesktop.systemd1.Socket";
const SYSTEMD_TIMER_IFACE: &str = "org.freedesktop.systemd1.Timer";
const SYSTEMD_PATH_IFACE: &str = "org.freedesktop.systemd1.Path";
const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";
const SYSTEMD_PRIVATE_PATH: &str = "/run/systemd/private";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemdTransport {
    SystemdPrivateP2p,
}

impl SystemdTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemdPrivateP2p => "systemd_private_p2p",
        }
    }
}

pub struct SystemdClient {
    conn: Connection,
    transport: SystemdTransport,
    p2p_telemetry: Arc<P2pTelemetry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecStartItem {
    pub path: String,
    pub argv: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitProperties {
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub fragment_path: String,
    pub drop_in_paths: Vec<String>,
    pub names: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub wants: Vec<String>,
    pub requires: Vec<String>,
    pub requisite: Vec<String>,
    pub part_of: Vec<String>,
    pub binds_to: Vec<String>,
    pub conflicts: Vec<String>,
    pub triggers: Vec<String>,
    pub failure_action: String,
    pub job_timeout_usec: u64,
    pub job_timeout_action: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceProperties {
    pub service_type: String,
    pub exec_start: Vec<ExecStartItem>,
    pub timeout_start_usec: u64,
    pub timeout_stop_usec: u64,
    pub timeout_abort_usec: u64,
    pub remain_after_exit: bool,
    pub user: String,
    pub managed_oom_preference: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketProperties {
    pub listen: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerProperties {
    pub unit: String,
    pub persistent: bool,
    pub timers_calendar: Vec<(String, String, u64)>,
    pub timers_monotonic: Vec<(String, u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathProperties {
    pub unit: String,
    pub paths: Vec<(String, String)>,
}

impl SystemdClient {
    /// Connects directly to PID 1 over `/run/systemd/private` p2p (UID 0
    /// `SO_PEERCRED` EXTERNAL auth) so early-boot verification
    /// (`loam-boot-verify.service`, `Before=multi-user.target`) and
    /// broker-loss recovery never block on `dbus-broker.service`.
    pub fn connect_private(timeout: Duration) -> Result<Self> {
        let (p2p_conn, telemetry) =
            connect_systemd_private(Path::new(SYSTEMD_PRIVATE_PATH), timeout)
                .and_then(|(sock, guid, telemetry)| {
                    let guid = zbus::Guid::try_from(guid.as_str())
                        .context("parsing systemd private server GUID")?
                        .to_owned();
                    let conn = Builder::authenticated_socket(sock, guid)
                        .context("configuring authenticated systemd private socket")?
                        .p2p()
                        .method_timeout(timeout)
                        .build()
                        .context("building zbus p2p connection")?;
                    Ok((conn, telemetry))
                })
                .context("connecting to systemd via /run/systemd/private p2p")?;

        Ok(Self {
            conn: p2p_conn,
            transport: SystemdTransport::SystemdPrivateP2p,
            p2p_telemetry: telemetry,
        })
    }

    pub fn transport(&self) -> SystemdTransport {
        self.transport
    }

    fn telemetry_suffix(&self) -> String {
        format!(" [{}]", self.p2p_telemetry.summary())
    }

    pub fn load_unit(&self, unit_name: &str) -> Result<OwnedObjectPath> {
        let reply = self
            .conn
            .call_method(
                None::<&str>,
                SYSTEMD_PATH,
                Some(SYSTEMD_MANAGER_IFACE),
                "LoadUnit",
                &(unit_name,),
            )
            .with_context(|| {
                format!("Manager.LoadUnit('{unit_name}'){}", self.telemetry_suffix())
            })?;
        let path: OwnedObjectPath = reply
            .body()
            .deserialize()
            .with_context(|| format!("decoding LoadUnit('{unit_name}') path"))?;
        Ok(path)
    }

    fn get_all_props(
        &self,
        unit_path: &ObjectPath<'_>,
        iface: &str,
    ) -> Result<HashMap<String, OwnedValue>> {
        let reply = self
            .conn
            .call_method(
                None::<&str>,
                unit_path.clone(),
                Some(DBUS_PROPS_IFACE),
                "GetAll",
                &(iface,),
            )
            .with_context(|| {
                format!(
                    "Properties.GetAll('{iface}') on '{unit_path}'{}",
                    self.telemetry_suffix()
                )
            })?;
        let map: HashMap<String, OwnedValue> = reply
            .body()
            .deserialize()
            .with_context(|| format!("decoding Properties.GetAll('{iface}')"))?;
        Ok(map)
    }

    pub fn get_unit_properties(&self, unit_path: &ObjectPath<'_>) -> Result<UnitProperties> {
        let props = self.get_all_props(unit_path, SYSTEMD_UNIT_IFACE)?;
        Ok(UnitProperties {
            load_state: prop_string(&props, "LoadState")?,
            active_state: prop_string(&props, "ActiveState")?,
            sub_state: prop_string(&props, "SubState")?,
            fragment_path: prop_string(&props, "FragmentPath")?,
            drop_in_paths: prop_string_vec(&props, "DropInPaths")?,
            names: prop_string_vec(&props, "Names")?,
            after: prop_string_vec(&props, "After")?,
            before: prop_string_vec(&props, "Before")?,
            wants: prop_string_vec(&props, "Wants")?,
            requires: prop_string_vec(&props, "Requires")?,
            requisite: prop_string_vec(&props, "Requisite")?,
            part_of: prop_string_vec(&props, "PartOf")?,
            binds_to: prop_string_vec(&props, "BindsTo")?,
            conflicts: prop_string_vec(&props, "Conflicts")?,
            triggers: prop_string_vec(&props, "Triggers")?,
            failure_action: prop_string(&props, "FailureAction")?,
            job_timeout_usec: prop_u64(&props, "JobTimeoutUSec")?,
            job_timeout_action: prop_string(&props, "JobTimeoutAction")?,
        })
    }

    pub fn get_service_properties(&self, unit_path: &ObjectPath<'_>) -> Result<ServiceProperties> {
        let props = self.get_all_props(unit_path, SYSTEMD_SERVICE_IFACE)?;
        Ok(ServiceProperties {
            service_type: prop_string(&props, "Type")?,
            exec_start: prop_exec_start(&props, "ExecStart")?,
            timeout_start_usec: prop_u64(&props, "TimeoutStartUSec")?,
            timeout_stop_usec: prop_u64(&props, "TimeoutStopUSec")?,
            timeout_abort_usec: prop_u64(&props, "TimeoutAbortUSec")?,
            remain_after_exit: prop_bool(&props, "RemainAfterExit")?,
            user: prop_string(&props, "User")?,
            managed_oom_preference: prop_string(&props, "ManagedOOMPreference")?,
        })
    }

    pub fn get_socket_properties(&self, unit_path: &ObjectPath<'_>) -> Result<SocketProperties> {
        let props = self.get_all_props(unit_path, SYSTEMD_SOCKET_IFACE)?;
        Ok(SocketProperties {
            listen: prop_string_pair_vec(&props, "Listen")?,
        })
    }

    pub fn get_timer_properties(&self, unit_path: &ObjectPath<'_>) -> Result<TimerProperties> {
        let props = self.get_all_props(unit_path, SYSTEMD_TIMER_IFACE)?;
        Ok(TimerProperties {
            unit: prop_string(&props, "Unit")?,
            persistent: prop_bool(&props, "Persistent")?,
            timers_calendar: prop_timers_calendar(&props, "TimersCalendar")?,
            timers_monotonic: prop_timers_monotonic(&props, "TimersMonotonic")?,
        })
    }

    pub fn get_path_properties(&self, unit_path: &ObjectPath<'_>) -> Result<PathProperties> {
        let props = self.get_all_props(unit_path, SYSTEMD_PATH_IFACE)?;
        Ok(PathProperties {
            unit: prop_string(&props, "Unit")?,
            paths: prop_string_pair_vec(&props, "Paths")?,
        })
    }
}

fn prop_string(map: &HashMap<String, OwnedValue>, key: &str) -> Result<String> {
    let val = map
        .get(key)
        .with_context(|| format!("missing systemd property '{key}'"))?;
    let s: String = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not a String: {e}"))?;
    Ok(s)
}

fn prop_u64(map: &HashMap<String, OwnedValue>, key: &str) -> Result<u64> {
    let val = map
        .get(key)
        .with_context(|| format!("missing systemd property '{key}'"))?;
    let v: u64 = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not a u64: {e}"))?;
    Ok(v)
}

fn prop_bool(map: &HashMap<String, OwnedValue>, key: &str) -> Result<bool> {
    let val = map
        .get(key)
        .with_context(|| format!("missing systemd property '{key}'"))?;
    let v: bool = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not a bool: {e}"))?;
    Ok(v)
}

fn prop_string_vec(map: &HashMap<String, OwnedValue>, key: &str) -> Result<Vec<String>> {
    let val = map
        .get(key)
        .with_context(|| format!("missing systemd property '{key}'"))?;
    let v: Vec<String> = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not Vec<String>: {e}"))?;
    Ok(v)
}

fn prop_string_pair_vec(
    map: &HashMap<String, OwnedValue>,
    key: &str,
) -> Result<Vec<(String, String)>> {
    let val = map
        .get(key)
        .with_context(|| format!("missing systemd property '{key}'"))?;
    let items: Vec<(String, String)> = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not a(ss): {e}"))?;
    Ok(items)
}

fn prop_timers_calendar(
    map: &HashMap<String, OwnedValue>,
    key: &str,
) -> Result<Vec<(String, String, u64)>> {
    let val = map
        .get(key)
        .with_context(|| format!("missing systemd property '{key}'"))?;
    let items: Vec<(String, String, u64)> = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not a(sst): {e}"))?;
    Ok(items)
}

fn prop_timers_monotonic(
    map: &HashMap<String, OwnedValue>,
    key: &str,
) -> Result<Vec<(String, u64, u64)>> {
    let val = map
        .get(key)
        .with_context(|| format!("missing systemd property '{key}'"))?;
    let items: Vec<(String, u64, u64)> = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not a(stt): {e}"))?;
    Ok(items)
}

fn prop_exec_start(map: &HashMap<String, OwnedValue>, key: &str) -> Result<Vec<ExecStartItem>> {
    let val = map
        .get(key)
        .with_context(|| format!("missing systemd property '{key}'"))?;
    let Value::Array(arr) = &**val else {
        bail!("property '{key}' is not a D-Bus array");
    };
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr.iter() {
        let Value::Structure(st) = elem else {
            bail!("property '{key}' element is not a D-Bus struct");
        };
        let fields = st.fields();
        if fields.len() < 2 {
            bail!(
                "property '{key}' struct has {} fields (expected >= 2)",
                fields.len()
            );
        }
        let path: String = fields[0]
            .try_clone()
            .context("cloning ExecStart path")?
            .try_into()
            .map_err(|e| anyhow!("ExecStart[0] is not a String: {e}"))?;
        let argv: Vec<String> = fields[1]
            .try_clone()
            .context("cloning ExecStart argv")?
            .try_into()
            .map_err(|e| anyhow!("ExecStart[1] is not Vec<String>: {e}"))?;
        out.push(ExecStartItem { path, argv });
    }
    Ok(out)
}
