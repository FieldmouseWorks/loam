//! Resilient blocking `zbus` client for systemd PID 1 supporting BOTH the
//! system bus (`org.freedesktop.systemd1`) and direct peer-to-peer fallback on
//! `unix:path=/run/systemd/private` (UID 0 `SO_PEERCRED` EXTERNAL auth,
//! `M2_SPEC.md` §6.4).
//!
//! Enforces:
//! - Bounded connection establishment & reconnect attempts (`S14`),
//! - Sender/path-authenticated `JobRemoved` signal matching (`S3`),
//! - Strict separation of idempotent reads (`call_resilient`) from mutations
//!   (`start_unit`, `stop_unit`, `restart_unit`, `start_transient_unit`), which
//!   reconcile live PID 1 jobs/state/InvocationID on ambiguous disconnects
//!   instead of blindly re-submitting (`S2`).

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use zbus::blocking::Connection;
use zbus::export::futures_core::Stream;
use zbus::message::Type as MessageType;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{AsyncDrop, MatchRule, MessageStream};

pub use crate::dbus_props::{
    JobRemovedEvent, ListedUnit, PathProperties, ServiceProperties, SocketProperties, SystemdJob,
    TimerProperties, UnitProperties,
};
use crate::dbus_props::{
    TransportTimeoutError, decode_path_properties, decode_service_properties,
    decode_socket_properties, decode_timer_properties, decode_unit_properties,
    is_dbus_method_error_suffix, open_p2p_connection, parse_authenticated_job_removed,
    parse_job_id_from_path, should_reconnect, try_connect_system_bus,
};
use crate::p2p_socket::P2pTelemetry;

const SYSTEMD_DEST: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const SYSTEMD_UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SYSTEMD_JOB_IFACE: &str = "org.freedesktop.systemd1.Job";
const SYSTEMD_SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const SYSTEMD_SOCKET_IFACE: &str = "org.freedesktop.systemd1.Socket";
const SYSTEMD_TIMER_IFACE: &str = "org.freedesktop.systemd1.Timer";
const SYSTEMD_PATH_IFACE: &str = "org.freedesktop.systemd1.Path";
const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";
const MAX_RECONNECT_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemdTransport {
    SystemBus,
    SystemdPrivateP2p,
}

impl SystemdTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemBus => "system_bus",
            Self::SystemdPrivateP2p => "systemd_private_p2p",
        }
    }
}

/// RAII wrapper ensuring `zbus::MessageStream` is ALWAYS dropped via
/// `AsyncDrop::async_drop` inside `zbus::block_on` (never calling
/// `queue_remove_match` -> `tokio::task::spawn` outside a Tokio runtime).
struct ScopedMessageStream(Option<MessageStream>);

impl ScopedMessageStream {
    fn new(stream: MessageStream) -> Self {
        Self(Some(stream))
    }

    fn as_mut(&mut self) -> Option<&mut MessageStream> {
        self.0.as_mut()
    }
}

impl Drop for ScopedMessageStream {
    fn drop(&mut self) {
        if let Some(stream) = self.0.take() {
            zbus::block_on(async {
                let _ = tokio::time::timeout(Duration::from_millis(500), stream.async_drop()).await;
            });
        }
    }
}

pub struct SystemdClient {
    conn: Connection,
    transport: SystemdTransport,
    system_bus_owner: Option<String>,
    p2p_telemetry: Option<Arc<P2pTelemetry>>,
    timeout: Duration,
    deadline: Option<Instant>,
    subscribed: bool,
    job_stream: Option<ScopedMessageStream>,
}

impl SystemdClient {
    fn clear_job_stream(&mut self) {
        let _ = self.job_stream.take();
    }

    /// Sets an optional absolute deadline bounding all subsequent D-Bus calls
    /// and p2p reconnect attempts (`S14`).
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    fn effective_timeout(&self) -> Result<Duration> {
        match self.deadline {
            None => Ok(self.timeout),
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    bail!("systemd D-Bus operation exceeded absolute deadline");
                }
                Ok(rem.min(self.timeout))
            }
        }
    }

    /// Connects directly to PID 1 over `/run/systemd/private` p2p (UID 0
    /// `SO_PEERCRED` EXTERNAL auth), bounded by `timeout`.
    pub fn connect_private(timeout: Duration) -> Result<Self> {
        let (conn, telemetry) = open_p2p_connection(timeout)?;
        Ok(Self {
            conn,
            transport: SystemdTransport::SystemdPrivateP2p,
            system_bus_owner: None,
            p2p_telemetry: Some(telemetry),
            timeout,
            deadline: None,
            subscribed: false,
            job_stream: None,
        })
    }

    /// Resilient live-switch connector (`M2_SPEC.md` §6.4, `S14`): tries the
    /// system bus first (bounded `<= 1s` across connect, auth, and PID 1 owner
    /// probe) and falls back immediately to `/run/systemd/private` p2p within
    /// the remaining budget.
    pub fn connect_resilient(timeout: Duration) -> Result<Self> {
        let deadline = Instant::now() + timeout;
        let bus_budget = (timeout / 2).min(Duration::from_secs(1));
        if !bus_budget.is_zero()
            && let Ok((conn, owner)) = try_connect_system_bus(bus_budget, timeout)
        {
            return Ok(Self {
                conn,
                transport: SystemdTransport::SystemBus,
                system_bus_owner: Some(owner),
                p2p_telemetry: None,
                timeout,
                deadline: None,
                subscribed: false,
                job_stream: None,
            });
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            bail!("timed out connecting to systemd within {timeout:?}");
        }
        Self::connect_private(rem)
    }

    pub fn transport(&self) -> SystemdTransport {
        self.transport
    }

    fn dest(&self) -> Option<&'static str> {
        match self.transport {
            SystemdTransport::SystemBus => Some(SYSTEMD_DEST),
            SystemdTransport::SystemdPrivateP2p => None,
        }
    }

    fn telemetry_suffix(&self) -> String {
        match &self.p2p_telemetry {
            Some(t) => format!(" [{}]", t.summary()),
            None => format!(" [{}]", self.transport.as_str()),
        }
    }

    pub fn reconnect_private_resubscribe(&mut self) -> Result<()> {
        let default_dl = Instant::now() + self.timeout;
        let dl = self.deadline.map_or(default_dl, |d| d.min(default_dl));
        self.reconnect_private_resubscribe_until(dl)
    }

    /// Bounded reconnect helper that clamps `deadline` to `self.deadline` (`S14`).
    pub fn reconnect_private_resubscribe_until(&mut self, mut deadline: Instant) -> Result<()> {
        if let Some(client_dl) = self.deadline {
            deadline = deadline.min(client_dl);
        }
        let mut last_err = None;
        for _ in 0..MAX_RECONNECT_ATTEMPTS {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match open_p2p_connection(rem.min(self.timeout)) {
                Ok((conn, telemetry)) => {
                    self.clear_job_stream();
                    self.conn = conn;
                    self.transport = SystemdTransport::SystemdPrivateP2p;
                    self.system_bus_owner = None;
                    self.p2p_telemetry = Some(telemetry);
                    eprintln!(
                        "loam-switch: dbus reconnected transport={}",
                        self.transport.as_str()
                    );
                    if self.subscribed {
                        let prev_dl = self.deadline;
                        self.deadline = Some(deadline);
                        let sub_res = self.attach_subscription_inner();
                        self.deadline = prev_dl;
                        sub_res?;
                    }
                    return Ok(());
                }
                Err(e) => {
                    last_err = Some(e);
                    let sleep_for = Duration::from_millis(50)
                        .min(deadline.saturating_duration_since(Instant::now()));
                    if !sleep_for.is_zero() {
                        std::thread::sleep(sleep_for);
                    }
                }
            }
        }
        Err(last_err
            .unwrap_or_else(|| anyhow!("reconnect deadline exceeded for /run/systemd/private"))
            .context("reconnecting systemd D-Bus over /run/systemd/private p2p"))
    }

    /// Calls `Manager.Subscribe()` and attaches a sender/path-authenticated
    /// `JobRemoved` `MessageStream` BEFORE any unit job is submitted (`S3`).
    pub fn subscribe(&mut self) -> Result<()> {
        if self.subscribed && self.job_stream.is_some() {
            return Ok(());
        }
        self.subscribed = true;
        if let Err(err) = self.attach_subscription_inner() {
            if should_reconnect(&err) {
                self.reconnect_private_resubscribe()?;
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    /// Executes a single D-Bus method call strictly bounded by
    /// `self.effective_timeout()` (`S14`) while preserving typed `zbus::Error`
    /// in the `anyhow::Error` chain (`R2-3`).
    fn call_method_bounded<B>(
        &self,
        path: &ObjectPath<'_>,
        iface: &str,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        let eff = self.effective_timeout()?;
        let dest = self.dest();
        let inner = self.conn.inner();
        let res = zbus::block_on(async {
            tokio::time::timeout(
                eff,
                inner.call_method(dest, path.clone(), Some(iface), method, body),
            )
            .await
            .map_err(|_| {
                anyhow!(TransportTimeoutError(format!(
                    "{iface}.{method} timed out after {eff:?}{}",
                    self.telemetry_suffix()
                )))
            })?
            .map_err(anyhow::Error::from)
        });
        res.with_context(|| format!("{iface}.{method}('{path}'){}", self.telemetry_suffix()))
    }

    fn attach_subscription_inner(&mut self) -> Result<()> {
        let mut builder = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .interface(SYSTEMD_MANAGER_IFACE)
            .context("building JobRemoved interface match rule")?
            .member("JobRemoved")
            .context("building JobRemoved member match rule")?
            .path(SYSTEMD_PATH)
            .context("building JobRemoved object path match rule")?;
        if self.transport == SystemdTransport::SystemBus {
            builder = builder
                .sender(SYSTEMD_DEST)
                .context("building JobRemoved sender match rule")?;
        }
        let rule = builder.build();
        self.clear_job_stream();
        let stream_timeout = self.effective_timeout()?;
        let stream = ScopedMessageStream::new(
            zbus::block_on(async {
                tokio::time::timeout(
                    stream_timeout,
                    MessageStream::for_match_rule(rule, self.conn.inner(), Some(512)),
                )
                .await
                .map_err(|_| {
                    anyhow!(TransportTimeoutError(
                        "timed out registering JobRemoved match rule".into()
                    ))
                })?
                .map_err(anyhow::Error::from)
            })
            .context("subscribing JobRemoved MessageStream")?,
        );
        let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
        match self.call_method_bounded(&mgr_path, SYSTEMD_MANAGER_IFACE, "Subscribe", &()) {
            Ok(_) => {}
            Err(e) if is_dbus_method_error_suffix(&e, "AlreadySubscribed") => {}
            Err(e) => return Err(e.context("Manager.Subscribe() failed")),
        }
        self.job_stream = Some(stream);
        Ok(())
    }

    /// Drains any already-buffered authenticated `JobRemoved` signal without
    /// blocking (`S1`), returning `Ok(None)` when no signal is queued.
    pub fn try_next_job_removed_nonblocking(&mut self) -> Result<Option<JobRemovedEvent>> {
        if self.job_stream.is_none() {
            return Ok(None);
        }
        let expected_sender = self.system_bus_owner.clone();
        let is_bus = self.transport == SystemdTransport::SystemBus;
        let stream = self
            .job_stream
            .as_mut()
            .and_then(ScopedMessageStream::as_mut)
            .expect("job_stream attached");
        zbus::block_on(async {
            loop {
                let polled = poll_fn(|cx| match Pin::new(&mut *stream).poll_next(cx) {
                    Poll::Ready(item) => Poll::Ready(Some(item)),
                    Poll::Pending => Poll::Ready(None),
                })
                .await;
                match polled {
                    None => return Ok(None),
                    Some(None) => return Err(anyhow!("systemd D-Bus stream closed (EOF)")),
                    Some(Some(Err(e))) => return Err(anyhow!("systemd D-Bus stream error: {e}")),
                    Some(Some(Ok(msg))) => {
                        if let Some(ev) = parse_authenticated_job_removed(
                            &msg,
                            is_bus,
                            expected_sender.as_deref(),
                        )? {
                            return Ok(Some(ev));
                        }
                    }
                }
            }
        })
    }

    /// Waits up to `min(wait, effective_timeout)` for the next sender/path-
    /// authenticated `Manager.JobRemoved(uoss)` signal (`S3`, `S14`).
    pub fn next_job_removed(&mut self, wait: Duration) -> Result<Option<JobRemovedEvent>> {
        if self.job_stream.is_none() {
            self.subscribe()?;
        }
        let bounded_wait = wait.min(self.effective_timeout()?);
        let expected_sender = self.system_bus_owner.clone();
        let is_bus = self.transport == SystemdTransport::SystemBus;
        let stream = self
            .job_stream
            .as_mut()
            .and_then(ScopedMessageStream::as_mut)
            .expect("job_stream attached");
        let res = zbus::block_on(async {
            tokio::time::timeout(bounded_wait, async {
                loop {
                    let item = poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await;
                    match item {
                        None => return Err(anyhow!("systemd D-Bus stream closed (EOF)")),
                        Some(Err(e)) => return Err(anyhow!("systemd D-Bus stream error: {e}")),
                        Some(Ok(msg)) => {
                            if let Some(ev) = parse_authenticated_job_removed(
                                &msg,
                                is_bus,
                                expected_sender.as_deref(),
                            )? {
                                return Ok(ev);
                            }
                        }
                    }
                }
            })
            .await
        });
        match res {
            Ok(Ok(ev)) => Ok(Some(ev)),
            Ok(Err(e)) => Err(e),
            Err(_elapsed) => Ok(None),
        }
    }

    /// Retries ONLY idempotent read/control RPCs on transport disconnect (`S2`).
    fn call_idempotent<F, T>(&mut self, op: &str, mut f: F) -> Result<T>
    where
        F: FnMut(&Self) -> Result<T>,
    {
        let _ = self.effective_timeout()?;
        match f(self) {
            Ok(v) => Ok(v),
            Err(err) if should_reconnect(&err) => {
                self.reconnect_private_resubscribe()
                    .with_context(|| format!("reconnecting after '{op}' disconnect ({err:#})"))?;
                let _ = self.effective_timeout()?;
                f(self)
            }
            Err(err) => Err(err),
        }
    }

    pub fn load_unit(&self, unit_name: &str) -> Result<OwnedObjectPath> {
        let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
        let reply =
            self.call_method_bounded(&mgr_path, SYSTEMD_MANAGER_IFACE, "LoadUnit", &(unit_name,))?;
        reply
            .body()
            .deserialize()
            .with_context(|| format!("decoding LoadUnit('{unit_name}') path"))
    }

    pub fn load_unit_resilient(&mut self, unit_name: &str) -> Result<OwnedObjectPath> {
        self.call_idempotent("LoadUnit", |c| c.load_unit(unit_name))
    }

    pub fn get_unit_if_loaded(&mut self, unit_name: &str) -> Result<Option<OwnedObjectPath>> {
        self.call_idempotent("GetUnit", |c| {
            let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
            match c.call_method_bounded(&mgr_path, SYSTEMD_MANAGER_IFACE, "GetUnit", &(unit_name,))
            {
                Ok(reply) => {
                    Ok(Some(reply.body().deserialize().with_context(|| {
                        format!("decoding GetUnit('{unit_name}') path")
                    })?))
                }
                Err(e) if is_dbus_method_error_suffix(&e, "NoSuchUnit") => Ok(None),
                Err(e) => Err(e),
            }
        })
    }

    pub fn reload(&mut self) -> Result<()> {
        self.call_idempotent("Reload", |c| {
            let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
            let _ = c.call_method_bounded(&mgr_path, SYSTEMD_MANAGER_IFACE, "Reload", &())?;
            Ok(())
        })
    }

    pub fn reboot(&mut self) -> Result<()> {
        self.call_idempotent("Reboot", |c| {
            let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
            let _ = c.call_method_bounded(&mgr_path, SYSTEMD_MANAGER_IFACE, "Reboot", &())?;
            Ok(())
        })
    }

    /// Snapshots a unit's current `InvocationID` (or `None` if not loaded)
    /// before submitting a state-mutating job (`S1`, `S2`).
    pub(crate) fn snapshot_unit_invocation(&mut self, unit_name: &str) -> Result<Option<Vec<u8>>> {
        let Some(path) = self.get_unit_if_loaded(unit_name)? else {
            return Ok(None);
        };
        let props = self.get_unit_properties_resilient(&path.as_ref())?;
        Ok(Some(props.invocation_id))
    }

    fn find_live_job_for_unit(&mut self, unit_name: &str, kinds: &[&str]) -> Result<Option<u32>> {
        let jobs = self.list_jobs()?;
        Ok(jobs
            .into_iter()
            .find(|j| j.unit == unit_name && kinds.iter().any(|&k| k == j.kind))
            .map(|j| j.id))
    }

    fn call_unit_job_method(&self, method: &str, unit_name: &str, mode: &str) -> Result<u32> {
        let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
        let reply =
            self.call_method_bounded(&mgr_path, SYSTEMD_MANAGER_IFACE, method, &(unit_name, mode))?;
        let job_path: OwnedObjectPath = reply.body().deserialize()?;
        parse_job_id_from_path(job_path.as_str())
    }

    /// Reconciled `StartUnit` (`S1`, `S2`): captures ONE single `before_inv`
    /// snapshot used for both ambiguous-disconnect reconciliation AND returned
    /// to callers for `WaitedJob`. Never blindly resubmits on ambiguous
    /// disconnect (a canceled/dependency-failed start can leave the unit
    /// inactive with unchanged `InvocationID`).
    pub fn start_unit(
        &mut self,
        unit_name: &str,
        mode: &str,
    ) -> Result<(Option<u32>, Option<Vec<u8>>)> {
        let before_inv = self.snapshot_unit_invocation(unit_name)?;
        match self.call_unit_job_method("StartUnit", unit_name, mode) {
            Ok(id) => Ok((Some(id), before_inv)),
            Err(err) if should_reconnect(&err) => {
                self.reconnect_private_resubscribe().with_context(|| {
                    format!("reconnecting after StartUnit disconnect ({err:#})")
                })?;
                if let Some(id) = self.find_live_job_for_unit(unit_name, &["start", "restart"])? {
                    return Ok((Some(id), before_inv));
                }
                let Some(path) = self.get_unit_if_loaded(unit_name)? else {
                    bail!(
                        "ambiguous StartUnit('{unit_name}') disconnect: unit absent/GC'd after reconnect"
                    );
                };
                let props = self.get_unit_properties_resilient(&path.as_ref())?;
                if !props.invocation_id.iter().all(|&b| b == 0)
                    && before_inv.as_deref() != Some(props.invocation_id.as_slice())
                {
                    return Ok((None, before_inv));
                }
                bail!(
                    "ambiguous StartUnit('{unit_name}') disconnect: active='{}' without live job or new InvocationID",
                    props.active_state
                );
            }
            Err(err) => Err(err),
        }
    }

    /// Reconciled `StopUnit` (`S2`): checks live jobs/inactive state before
    /// retrying after an ambiguous disconnect.
    pub fn stop_unit(&mut self, unit_name: &str, mode: &str) -> Result<Option<u32>> {
        match self.call_unit_job_method("StopUnit", unit_name, mode) {
            Ok(id) => Ok(Some(id)),
            Err(err) if should_reconnect(&err) => {
                self.reconnect_private_resubscribe()
                    .with_context(|| format!("reconnecting after StopUnit disconnect ({err:#})"))?;
                if let Some(id) = self.find_live_job_for_unit(unit_name, &["stop"])? {
                    return Ok(Some(id));
                }
                match self.get_unit_if_loaded(unit_name)? {
                    None => return Ok(None),
                    Some(path) => {
                        let props = self.get_unit_properties_resilient(&path.as_ref())?;
                        if props.active_state == "inactive" || props.active_state == "failed" {
                            return Ok(None);
                        }
                    }
                }
                Ok(Some(
                    self.call_unit_job_method("StopUnit", unit_name, mode)?,
                ))
            }
            Err(err) => Err(err),
        }
    }

    /// Reconciled `RestartUnit` (`S1`, `S2`): captures ONE `before_inv` snapshot
    /// returned alongside the job ID; on ambiguous disconnect NEVER accepts a
    /// standalone `stop` job, NEVER triggers a duplicate restart, and fails
    /// closed if the unit is absent/GC'd or its outcome is ambiguous.
    pub fn restart_unit(
        &mut self,
        unit_name: &str,
        mode: &str,
    ) -> Result<(Option<u32>, Option<Vec<u8>>)> {
        let before_inv = self.snapshot_unit_invocation(unit_name)?;
        match self.call_unit_job_method("RestartUnit", unit_name, mode) {
            Ok(id) => Ok((Some(id), before_inv)),
            Err(err) if should_reconnect(&err) => {
                self.reconnect_private_resubscribe().with_context(|| {
                    format!("reconnecting after RestartUnit disconnect ({err:#})")
                })?;
                if let Some(id) = self.find_live_job_for_unit(unit_name, &["restart", "start"])? {
                    return Ok((Some(id), before_inv));
                }
                let Some(path) = self.get_unit_if_loaded(unit_name)? else {
                    bail!(
                        "ambiguous RestartUnit('{unit_name}') disconnect: unit absent/GC'd after reconnect"
                    );
                };
                let props = self.get_unit_properties_resilient(&path.as_ref())?;
                if !props.invocation_id.iter().all(|&b| b == 0)
                    && before_inv.as_deref() != Some(props.invocation_id.as_slice())
                {
                    return Ok((None, before_inv));
                }
                bail!(
                    "ambiguous RestartUnit('{unit_name}') disconnect: no restart/start job and InvocationID unchanged"
                );
            }
            Err(err) => Err(err),
        }
    }

    pub fn kill_unit(&mut self, unit_name: &str, who: &str, signal: i32) -> Result<()> {
        self.call_idempotent("KillUnit", |c| {
            let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
            match c.call_method_bounded(
                &mgr_path,
                SYSTEMD_MANAGER_IFACE,
                "KillUnit",
                &(unit_name, who, signal),
            ) {
                Ok(_) => Ok(()),
                Err(e) if is_dbus_method_error_suffix(&e, "NoSuchUnit") => Ok(()),
                Err(e) => Err(e),
            }
        })
    }

    pub fn kill_unit_strict(&mut self, unit_name: &str, who: &str, signal: i32) -> Result<()> {
        self.call_idempotent("KillUnit", |c| {
            let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
            let _ = c.call_method_bounded(
                &mgr_path,
                SYSTEMD_MANAGER_IFACE,
                "KillUnit",
                &(unit_name, who, signal),
            )?;
            Ok(())
        })
    }

    pub fn reset_failed_unit(&mut self, unit_name: &str) -> Result<()> {
        self.call_idempotent("ResetFailedUnit", |c| {
            let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
            match c.call_method_bounded(
                &mgr_path,
                SYSTEMD_MANAGER_IFACE,
                "ResetFailedUnit",
                &(unit_name,),
            ) {
                Ok(_) => Ok(()),
                Err(e) if is_dbus_method_error_suffix(&e, "NoSuchUnit") => Ok(()),
                Err(e) => Err(e),
            }
        })
    }

    /// Reconciled `StartTransientUnit` (`S2`): on ambiguous disconnect, checks
    /// live jobs AND `GetUnit(unit_name)`, failing closed if the transient unit
    /// is absent/GC'd rather than blindly resubmitting.
    pub fn start_transient_unit(
        &mut self,
        unit_name: &str,
        mode: &str,
        props: &[(&str, OwnedValue)],
    ) -> Result<Option<u32>> {
        let aux: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();
        let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
        let borrowed_props: Vec<(&str, Value<'_>)> = props
            .iter()
            .map(|(k, v)| {
                let cloned = v.try_clone().context("cloning transient property value")?;
                Ok((*k, Value::from(cloned)))
            })
            .collect::<Result<Vec<_>>>()?;
        let res = self.call_method_bounded(
            &mgr_path,
            SYSTEMD_MANAGER_IFACE,
            "StartTransientUnit",
            &(unit_name, mode, borrowed_props, &aux),
        );
        match res {
            Ok(reply) => {
                let job_path: OwnedObjectPath = reply.body().deserialize()?;
                Ok(Some(parse_job_id_from_path(job_path.as_str())?))
            }
            Err(err) if should_reconnect(&err) => {
                self.reconnect_private_resubscribe().with_context(|| {
                    format!("reconnecting after StartTransientUnit disconnect ({err:#})")
                })?;
                if let Some(id) = self.find_live_job_for_unit(unit_name, &["start"])? {
                    return Ok(Some(id));
                }
                if self.get_unit_if_loaded(unit_name)?.is_some() {
                    return Ok(None);
                }
                bail!(
                    "ambiguous StartTransientUnit('{unit_name}') disconnect: unit absent/GC'd after reconnect"
                );
            }
            Err(err) => Err(err),
        }
    }

    pub fn list_jobs(&mut self) -> Result<Vec<SystemdJob>> {
        self.call_idempotent("ListJobs", |c| {
            let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
            let reply = c.call_method_bounded(&mgr_path, SYSTEMD_MANAGER_IFACE, "ListJobs", &())?;
            let raw: Vec<(
                u32,
                String,
                String,
                String,
                OwnedObjectPath,
                OwnedObjectPath,
            )> = reply.body().deserialize().context("decoding ListJobs")?;
            Ok(raw
                .into_iter()
                .map(|(id, unit, kind, state, job_path, unit_path)| SystemdJob {
                    id,
                    unit,
                    kind,
                    state,
                    job_path,
                    unit_path,
                })
                .collect())
        })
    }

    pub fn cancel_job(&mut self, job_id: u32) -> Result<()> {
        self.call_idempotent("CancelJob", |c| {
            let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
            match c.call_method_bounded(&mgr_path, SYSTEMD_MANAGER_IFACE, "CancelJob", &(job_id,)) {
                Ok(_) => Ok(()),
                Err(e) if is_dbus_method_error_suffix(&e, "NoSuchJob") => Ok(()),
                Err(e) => Err(e),
            }
        })
    }

    pub fn get_job_before(&mut self, job_path: &ObjectPath<'_>) -> Result<Vec<SystemdJob>> {
        self.call_idempotent("Job.GetBefore", |c| {
            let reply = c.call_method_bounded(job_path, SYSTEMD_JOB_IFACE, "GetBefore", &())?;
            let raw: Vec<(
                u32,
                String,
                String,
                String,
                OwnedObjectPath,
                OwnedObjectPath,
            )> = reply
                .body()
                .deserialize()
                .context("decoding Job.GetBefore")?;
            Ok(raw
                .into_iter()
                .map(|(id, unit, kind, state, job_path, unit_path)| SystemdJob {
                    id,
                    unit,
                    kind,
                    state,
                    job_path,
                    unit_path,
                })
                .collect())
        })
    }

    pub fn list_units_by_patterns(
        &mut self,
        states: &[&str],
        patterns: &[&str],
    ) -> Result<Vec<ListedUnit>> {
        self.call_idempotent("ListUnitsByPatterns", |c| {
            let mgr_path = ObjectPath::from_static_str_unchecked(SYSTEMD_PATH);
            let reply = c.call_method_bounded(
                &mgr_path,
                SYSTEMD_MANAGER_IFACE,
                "ListUnitsByPatterns",
                &(states, patterns),
            )?;
            #[allow(clippy::type_complexity)]
            let raw: Vec<(
                String,
                String,
                String,
                String,
                String,
                String,
                OwnedObjectPath,
                u32,
                String,
                OwnedObjectPath,
            )> = reply
                .body()
                .deserialize()
                .context("decoding ListUnitsByPatterns")?;
            Ok(raw
                .into_iter()
                .map(
                    |(name, _, load_state, active_state, sub_state, _, unit_path, _, _, _)| {
                        ListedUnit {
                            name,
                            load_state,
                            active_state,
                            sub_state,
                            unit_path,
                        }
                    },
                )
                .collect())
        })
    }

    fn get_all_props(
        &self,
        unit_path: &ObjectPath<'_>,
        iface: &str,
    ) -> Result<HashMap<String, OwnedValue>> {
        let reply = self.call_method_bounded(unit_path, DBUS_PROPS_IFACE, "GetAll", &(iface,))?;
        reply
            .body()
            .deserialize()
            .with_context(|| format!("decoding Properties.GetAll('{iface}')"))
    }

    pub fn get_unit_properties(&self, unit_path: &ObjectPath<'_>) -> Result<UnitProperties> {
        decode_unit_properties(&self.get_all_props(unit_path, SYSTEMD_UNIT_IFACE)?)
    }

    pub fn get_unit_properties_resilient(
        &mut self,
        unit_path: &ObjectPath<'_>,
    ) -> Result<UnitProperties> {
        self.call_idempotent("Unit.GetAll", |c| c.get_unit_properties(unit_path))
    }

    pub fn get_service_properties(&self, unit_path: &ObjectPath<'_>) -> Result<ServiceProperties> {
        decode_service_properties(&self.get_all_props(unit_path, SYSTEMD_SERVICE_IFACE)?)
    }

    pub fn get_service_properties_resilient(
        &mut self,
        unit_path: &ObjectPath<'_>,
    ) -> Result<ServiceProperties> {
        self.call_idempotent("Service.GetAll", |c| c.get_service_properties(unit_path))
    }

    pub fn get_socket_properties(&self, unit_path: &ObjectPath<'_>) -> Result<SocketProperties> {
        decode_socket_properties(&self.get_all_props(unit_path, SYSTEMD_SOCKET_IFACE)?)
    }

    pub fn get_socket_properties_resilient(
        &mut self,
        unit_path: &ObjectPath<'_>,
    ) -> Result<SocketProperties> {
        self.call_idempotent("Socket.GetAll", |c| c.get_socket_properties(unit_path))
    }

    pub fn get_timer_properties(&self, unit_path: &ObjectPath<'_>) -> Result<TimerProperties> {
        decode_timer_properties(&self.get_all_props(unit_path, SYSTEMD_TIMER_IFACE)?)
    }

    pub fn get_timer_properties_resilient(
        &mut self,
        unit_path: &ObjectPath<'_>,
    ) -> Result<TimerProperties> {
        self.call_idempotent("Timer.GetAll", |c| c.get_timer_properties(unit_path))
    }

    pub fn get_path_properties(&self, unit_path: &ObjectPath<'_>) -> Result<PathProperties> {
        decode_path_properties(&self.get_all_props(unit_path, SYSTEMD_PATH_IFACE)?)
    }

    pub fn get_path_properties_resilient(
        &mut self,
        unit_path: &ObjectPath<'_>,
    ) -> Result<PathProperties> {
        self.call_idempotent("Path.GetAll", |c| c.get_path_properties(unit_path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p_socket::connect_systemd_private;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::thread;

    #[test]
    fn message_stream_and_timed_wait_run_cleanly_inside_tokio_runtime() {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-switch-test-tmp")
        };
        std::fs::create_dir_all(&base).unwrap();
        let sock_path = base.join(format!("dbus-stream-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(sock_path.clone());

        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut zero = [0u8; 1];
            conn.read_exact(&mut zero).unwrap();
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            conn.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            conn.write_all(b"AGREE_UNIX_FD\r\n").unwrap();
            conn.flush().unwrap();
            thread::sleep(Duration::from_millis(200));
        });

        let (sock, guid, telemetry) =
            connect_systemd_private(&sock_path, Duration::from_secs(5)).unwrap();
        let guid = zbus::Guid::try_from(guid.as_str()).unwrap().to_owned();
        let async_conn = zbus::block_on(async {
            zbus::connection::Builder::authenticated_socket(sock, guid)
                .unwrap()
                .p2p()
                .method_timeout(Duration::from_secs(5))
                .build()
                .await
                .unwrap()
        });
        let mut client = SystemdClient {
            conn: Connection::from(async_conn),
            transport: SystemdTransport::SystemdPrivateP2p,
            system_bus_owner: None,
            p2p_telemetry: Some(telemetry),
            timeout: Duration::from_secs(5),
            deadline: None,
            subscribed: true,
            job_stream: None,
        };
        let rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .interface(SYSTEMD_MANAGER_IFACE)
            .unwrap()
            .member("JobRemoved")
            .unwrap()
            .path(SYSTEMD_PATH)
            .unwrap()
            .build();
        let stream = ScopedMessageStream::new(
            zbus::block_on(async {
                MessageStream::for_match_rule(rule, client.conn.inner(), Some(64)).await
            })
            .unwrap(),
        );
        client.job_stream = Some(stream);
        client.subscribe().unwrap();
        assert_eq!(client.try_next_job_removed_nonblocking().unwrap(), None);
        assert_eq!(
            client.next_job_removed(Duration::from_millis(40)).unwrap(),
            None
        );
        drop(client);
        server.join().unwrap();
    }
}
