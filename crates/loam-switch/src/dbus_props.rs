//! D-Bus property DTOs, value decoders, and reconnect classification for
//! `SystemdClient` (`M2_SPEC.md` §5.2 & §6.4).

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use zbus::blocking::Connection;
use zbus::message::Type as MessageType;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use crate::p2p_socket::{P2pTelemetry, connect_systemd_private_async};

const SYSTEMD_DEST: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";
const DBUS_DEST: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_IFACE: &str = "org.freedesktop.DBus";
const SYSTEMD_PRIVATE_PATH: &str = "/run/systemd/private";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRemovedEvent {
    pub id: u32,
    pub job_path: String,
    pub unit: String,
    pub result: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecStartItem {
    pub path: String,
    pub argv: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdJob {
    pub id: u32,
    pub unit: String,
    pub kind: String,
    pub state: String,
    pub job_path: OwnedObjectPath,
    pub unit_path: OwnedObjectPath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedUnit {
    pub name: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub unit_path: OwnedObjectPath,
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
    pub invocation_id: Vec<u8>,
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
    pub main_pid: u32,
    pub control_group: String,
    pub result: String,
    pub exec_main_code: i32,
    pub exec_main_status: i32,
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
    pub next_elapse_usec_monotonic: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathProperties {
    pub unit: String,
    pub paths: Vec<(String, String)>,
}

/// Typed transport timeout marker preserved through `anyhow::Error` (`R2-3`, `S14`).
#[derive(Debug)]
pub(crate) struct TransportTimeoutError(pub String);

impl std::fmt::Display for TransportTimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransportTimeoutError {}

/// Typed disconnect/transport-loss classifier (`R2-3`): inspects typed
/// `zbus::Error`, `std::io::ErrorKind`, and `TransportTimeoutError` in the
/// error chain — NEVER string-matching ordinary systemd error messages!
pub(crate) fn should_reconnect(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if cause.is::<TransportTimeoutError>() {
            return true;
        }
        if let Some(ze) = cause.downcast_ref::<zbus::Error>() {
            return is_reconnectable_zbus_error(ze);
        }
        if let Some(ioe) = cause.downcast_ref::<io::Error>()
            && is_reconnectable_io_kind(ioe.kind())
        {
            return true;
        }
    }
    false
}

fn is_reconnectable_io_kind(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::TimedOut
            | io::ErrorKind::WriteZero
    )
}

fn is_reconnectable_dbus_name(name: &str) -> bool {
    matches!(
        name,
        "org.freedesktop.DBus.Error.NoReply"
            | "org.freedesktop.DBus.Error.Disconnected"
            | "org.freedesktop.DBus.Error.NameHasNoOwner"
            | "org.freedesktop.DBus.Error.Timeout"
            | "org.freedesktop.DBus.Error.ServiceUnknown"
    )
}

fn is_reconnectable_zbus_error(ze: &zbus::Error) -> bool {
    match ze {
        zbus::Error::InputOutput(arc_io) => is_reconnectable_io_kind(arc_io.kind()),
        zbus::Error::MethodError(name, _, _) => is_reconnectable_dbus_name(name.as_str()),
        zbus::Error::FDO(fdo) => matches!(
            fdo.as_ref(),
            zbus::fdo::Error::Disconnected(_)
                | zbus::fdo::Error::NoReply(_)
                | zbus::fdo::Error::NameHasNoOwner(_)
                | zbus::fdo::Error::Timeout(_)
                | zbus::fdo::Error::ServiceUnknown(_)
        ),
        _ => false,
    }
}

pub(crate) fn is_dbus_method_error_suffix(err: &anyhow::Error, suffix: &str) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<zbus::Error>(),
            Some(zbus::Error::MethodError(name, _, _)) if name.as_str().ends_with(suffix)
        )
    })
}

pub fn parse_job_id_from_path(job_path: &str) -> Result<u32> {
    let tail = job_path
        .rsplit('/')
        .next()
        .with_context(|| format!("invalid systemd job path '{job_path}'"))?;
    tail.parse::<u32>()
        .with_context(|| format!("parsing job id from '{job_path}'"))
}

pub(crate) fn decode_unit_properties(
    props: &HashMap<String, OwnedValue>,
) -> Result<UnitProperties> {
    Ok(UnitProperties {
        load_state: prop_string(props, "LoadState")?,
        active_state: prop_string(props, "ActiveState")?,
        sub_state: prop_string(props, "SubState")?,
        fragment_path: prop_string(props, "FragmentPath")?,
        drop_in_paths: prop_string_vec(props, "DropInPaths")?,
        names: prop_string_vec(props, "Names")?,
        after: prop_string_vec(props, "After")?,
        before: prop_string_vec(props, "Before")?,
        wants: prop_string_vec(props, "Wants")?,
        requires: prop_string_vec(props, "Requires")?,
        requisite: prop_string_vec(props, "Requisite")?,
        part_of: prop_string_vec(props, "PartOf")?,
        binds_to: prop_string_vec(props, "BindsTo")?,
        conflicts: prop_string_vec(props, "Conflicts")?,
        triggers: prop_string_vec(props, "Triggers")?,
        failure_action: prop_string(props, "FailureAction")?,
        job_timeout_usec: prop_u64(props, "JobTimeoutUSec")?,
        job_timeout_action: prop_string(props, "JobTimeoutAction")?,
        invocation_id: prop_bytes_opt(props, "InvocationID")?,
    })
}

pub(crate) fn decode_service_properties(
    props: &HashMap<String, OwnedValue>,
) -> Result<ServiceProperties> {
    Ok(ServiceProperties {
        service_type: prop_string(props, "Type")?,
        exec_start: prop_exec_start(props, "ExecStart")?,
        timeout_start_usec: prop_u64(props, "TimeoutStartUSec")?,
        timeout_stop_usec: prop_u64(props, "TimeoutStopUSec")?,
        timeout_abort_usec: prop_u64(props, "TimeoutAbortUSec")?,
        remain_after_exit: prop_bool(props, "RemainAfterExit")?,
        user: prop_string(props, "User")?,
        managed_oom_preference: prop_string(props, "ManagedOOMPreference")?,
        main_pid: prop_u32_opt(props, "MainPID")?,
        control_group: prop_string_opt(props, "ControlGroup")?,
        result: prop_string_opt(props, "Result")?,
        exec_main_code: prop_i32_opt(props, "ExecMainCode")?,
        exec_main_status: prop_i32_opt(props, "ExecMainStatus")?,
    })
}

pub(crate) fn decode_socket_properties(
    props: &HashMap<String, OwnedValue>,
) -> Result<SocketProperties> {
    Ok(SocketProperties {
        listen: prop_string_pair_vec(props, "Listen")?,
    })
}

pub(crate) fn decode_timer_properties(
    props: &HashMap<String, OwnedValue>,
) -> Result<TimerProperties> {
    Ok(TimerProperties {
        unit: prop_string(props, "Unit")?,
        persistent: prop_bool(props, "Persistent")?,
        timers_calendar: prop_timers_calendar(props, "TimersCalendar")?,
        timers_monotonic: prop_timers_monotonic(props, "TimersMonotonic")?,
        next_elapse_usec_monotonic: prop_u64_opt(props, "NextElapseUSecMonotonic")?,
    })
}

pub(crate) fn decode_path_properties(
    props: &HashMap<String, OwnedValue>,
) -> Result<PathProperties> {
    Ok(PathProperties {
        unit: prop_string(props, "Unit")?,
        paths: prop_string_pair_vec(props, "Paths")?,
    })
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

fn prop_string_opt(map: &HashMap<String, OwnedValue>, key: &str) -> Result<String> {
    if !map.contains_key(key) {
        return Ok(String::new());
    }
    prop_string(map, key)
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

fn prop_u64_opt(map: &HashMap<String, OwnedValue>, key: &str) -> Result<u64> {
    if !map.contains_key(key) {
        return Ok(0);
    }
    prop_u64(map, key)
}

fn prop_u32_opt(map: &HashMap<String, OwnedValue>, key: &str) -> Result<u32> {
    let Some(val) = map.get(key) else {
        return Ok(0);
    };
    let v: u32 = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not a u32: {e}"))?;
    Ok(v)
}

fn prop_i32_opt(map: &HashMap<String, OwnedValue>, key: &str) -> Result<i32> {
    let Some(val) = map.get(key) else {
        return Ok(0);
    };
    let v: i32 = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not an i32: {e}"))?;
    Ok(v)
}

fn prop_bytes_opt(map: &HashMap<String, OwnedValue>, key: &str) -> Result<Vec<u8>> {
    let Some(val) = map.get(key) else {
        return Ok(Vec::new());
    };
    let v: Vec<u8> = val
        .try_clone()
        .context("cloning property value")?
        .try_into()
        .map_err(|e| anyhow!("property '{key}' is not ay: {e}"))?;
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

pub(crate) fn parse_authenticated_job_removed(
    msg: &zbus::Message,
    is_system_bus: bool,
    expected_sender: Option<&str>,
) -> Result<Option<JobRemovedEvent>> {
    let hdr = msg.header();
    if hdr.message_type() != MessageType::Signal
        || hdr.interface().map(|i| i.as_str()) != Some(SYSTEMD_MANAGER_IFACE)
        || hdr.member().map(|m| m.as_str()) != Some("JobRemoved")
        || hdr.path().map(|p| p.as_str()) != Some(SYSTEMD_PATH)
    {
        return Ok(None);
    }
    if is_system_bus {
        let sender = hdr.sender().map(|s| s.as_str());
        if expected_sender.is_none() || sender != expected_sender {
            return Ok(None);
        }
    }
    let (id, job_path, unit, result): (u32, OwnedObjectPath, String, String) = msg
        .body()
        .deserialize()
        .context("decoding JobRemoved(uoss) signal")?;
    let expected_job_path = format!("/org/freedesktop/systemd1/job/{id}");
    if job_path.as_str() != expected_job_path {
        return Ok(None);
    }
    Ok(Some(JobRemovedEvent {
        id,
        job_path: job_path.to_string(),
        unit,
        result,
    }))
}

/// Connects to `/run/systemd/private` p2p with ONE single `tokio::time::timeout`
/// spanning socket connect, SASL EXTERNAL auth, and `zbus::Builder::build()` (`S14`).
pub(crate) fn open_p2p_connection(timeout: Duration) -> Result<(Connection, Arc<P2pTelemetry>)> {
    let (async_conn, telemetry) = zbus::block_on(async {
        tokio::time::timeout(timeout, async {
            let (sock, guid, telemetry) =
                connect_systemd_private_async(Path::new(SYSTEMD_PRIVATE_PATH)).await?;
            let guid = zbus::Guid::try_from(guid.as_str())
                .context("parsing systemd private server GUID")?
                .to_owned();
            let conn = zbus::connection::Builder::authenticated_socket(sock, guid)
                .context("configuring authenticated systemd private socket")?
                .p2p()
                .method_timeout(timeout)
                .build()
                .await
                .context("building zbus p2p connection")?;
            Ok::<(zbus::Connection, Arc<P2pTelemetry>), anyhow::Error>((conn, telemetry))
        })
        .await
        .map_err(|_| {
            anyhow!(TransportTimeoutError(format!(
                "timed out connecting/authenticating /run/systemd/private after {timeout:?}"
            )))
        })?
    })
    .context("connecting to systemd via /run/systemd/private p2p")?;
    Ok((Connection::from(async_conn), telemetry))
}

pub(crate) fn try_connect_system_bus(
    probe_timeout: Duration,
    method_timeout: Duration,
) -> Result<(Connection, String)> {
    let async_conn = zbus::block_on(async {
        tokio::time::timeout(probe_timeout, async {
            let conn = zbus::connection::Builder::system()
                .context("configuring system bus builder")?
                .method_timeout(method_timeout)
                .build()
                .await
                .context("connecting to system bus")?;
            let owner_reply = conn
                .call_method(
                    Some(DBUS_DEST),
                    DBUS_PATH,
                    Some(DBUS_IFACE),
                    "GetNameOwner",
                    &(SYSTEMD_DEST,),
                )
                .await
                .context("resolving org.freedesktop.systemd1 unique bus owner")?;
            let owner: String = owner_reply
                .body()
                .deserialize()
                .context("decoding systemd unique bus owner")?;
            if !owner.starts_with(':') {
                bail!("unexpected systemd unique bus owner '{owner}'");
            }
            conn.call_method(
                Some(SYSTEMD_DEST),
                SYSTEMD_PATH,
                Some(DBUS_PROPS_IFACE),
                "Get",
                &(SYSTEMD_MANAGER_IFACE, "Version"),
            )
            .await
            .context("probing systemd on system bus")?;
            Ok::<(zbus::Connection, String), anyhow::Error>((conn, owner))
        })
        .await
        .map_err(|_| anyhow!("timed out connecting to system bus"))?
    })?;
    Ok((Connection::from(async_conn.0), async_conn.1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_job_removed_enforces_sender_path_and_job_path() {
        let ok_path = OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/77").unwrap();
        let bad_job_path = OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/78").unwrap();
        let valid_msg = zbus::Message::signal(SYSTEMD_PATH, SYSTEMD_MANAGER_IFACE, "JobRemoved")
            .unwrap()
            .sender(":1.0")
            .unwrap()
            .build(&(77u32, ok_path.clone(), "probe.service", "done"))
            .unwrap();
        assert_eq!(
            parse_authenticated_job_removed(&valid_msg, true, Some(":1.0")).unwrap(),
            Some(JobRemovedEvent {
                id: 77,
                job_path: "/org/freedesktop/systemd1/job/77".into(),
                unit: "probe.service".into(),
                result: "done".into(),
            })
        );
        // Wrong sender on system bus MUST be rejected (S3).
        assert_eq!(
            parse_authenticated_job_removed(&valid_msg, true, Some(":1.999")).unwrap(),
            None
        );
        assert_eq!(
            parse_authenticated_job_removed(&valid_msg, true, None).unwrap(),
            None
        );
        // Wrong object path MUST be rejected.
        let bad_path_msg = zbus::Message::signal("/evil/path", SYSTEMD_MANAGER_IFACE, "JobRemoved")
            .unwrap()
            .sender(":1.0")
            .unwrap()
            .build(&(77u32, ok_path, "probe.service", "done"))
            .unwrap();
        assert_eq!(
            parse_authenticated_job_removed(&bad_path_msg, true, Some(":1.0")).unwrap(),
            None
        );
        // Mismatched job path vs id MUST be rejected.
        let bad_job_msg = zbus::Message::signal(SYSTEMD_PATH, SYSTEMD_MANAGER_IFACE, "JobRemoved")
            .unwrap()
            .sender(":1.0")
            .unwrap()
            .build(&(77u32, bad_job_path, "probe.service", "done"))
            .unwrap();
        assert_eq!(
            parse_authenticated_job_removed(&bad_job_msg, true, Some(":1.0")).unwrap(),
            None
        );
    }

    #[test]
    fn typed_reconnect_classifier_handles_zbus_unexpected_eof_and_ignores_socket_method_errors() {
        // R2-3: zbus-5.19.2 UnexpectedEof("failed to receive message") MUST reconnect!
        let eof_err: anyhow::Error = zbus::Error::InputOutput(Arc::new(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "failed to receive message",
        )))
        .into();
        assert!(should_reconnect(&eof_err));

        // Ordinary systemd method error whose message mentions `.socket` MUST NOT reconnect!
        let dummy_msg = zbus::Message::method_call("/org/freedesktop/systemd1", "StartUnit")
            .unwrap()
            .build(&())
            .unwrap();
        let masked_err: anyhow::Error = zbus::Error::MethodError(
            zbus::names::OwnedErrorName::try_from("org.freedesktop.systemd1.UnitMasked").unwrap(),
            Some("Unit foo.socket is masked.".into()),
            dummy_msg.clone(),
        )
        .into();
        assert!(!should_reconnect(&masked_err));

        // Exact D-Bus broker drop error name MUST reconnect!
        let dropped_err: anyhow::Error = zbus::Error::MethodError(
            zbus::names::OwnedErrorName::try_from("org.freedesktop.DBus.Error.NameHasNoOwner")
                .unwrap(),
            Some("name vanished".into()),
            dummy_msg,
        )
        .into();
        assert!(should_reconnect(&dropped_err));
    }
}
