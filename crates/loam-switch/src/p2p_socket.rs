//! Peer-to-peer D-Bus socket adapter for systemd's `/run/systemd/private`.
//!
//! Systemd's private peer-to-peer socket sets the D-Bus `FieldCode::Sender`
//! (`0x07`) header field on replies and signals to the well-known name
//! `"org.freedesktop.systemd1"` rather than a `:1.x` unique name. Because
//! `zbus` strictly requires `UniqueName` syntax for `FieldCode::Sender`, this
//! adapter performs the D-Bus SASL `EXTERNAL` handshake directly and frames
//! incoming D-Bus messages on `/run/systemd/private`, normalizing non-unique
//! p2p `FieldCode::Sender` headers (`0x07 -> 0xFE`, an ignored unknown field
//! per D-Bus spec) in-place with zero byte-offset shifts.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::time::Duration;

#[cfg(test)]
use anyhow::anyhow;
use anyhow::{Context, Result, bail, ensure};
use rustix::process::getuid;
use zbus::connection::socket::{ReadHalf, Socket, Split, WriteHalf};

const DBUS_PRIMARY_HEADER_LEN: usize = 16;
const MAX_DBUS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_SASL_LINE_BYTES: usize = 1024;
const FIELD_CODE_SENDER: u8 = 7;
const FIELD_CODE_IGNORED_UNKNOWN: u8 = 0xFE;

#[derive(Debug, Default)]
pub struct P2pTelemetry {
    bytes_sent: AtomicU64,
    bytes_recv: AtomicU64,
    frames_recv: AtomicU64,
    sent_serial: AtomicU64,
    n_call: AtomicU64,
    n_ret: AtomicU64,
    n_err: AtomicU64,
    n_sig: AtomicU64,
    last_reply_serial: AtomicU64,
    last_frame_len: AtomicU64,
    raw_in_len: AtomicU64,
    ready_out_len: AtomicU64,
}

impl P2pTelemetry {
    pub fn summary(&self) -> String {
        format!(
            "sent={}B(ser={}) recv={}B frames={}(c={},r={},e={},s={}) last_rser={} last_len={} raw={} ready={}",
            self.bytes_sent.load(Ordering::Relaxed),
            self.sent_serial.load(Ordering::Relaxed),
            self.bytes_recv.load(Ordering::Relaxed),
            self.frames_recv.load(Ordering::Relaxed),
            self.n_call.load(Ordering::Relaxed),
            self.n_ret.load(Ordering::Relaxed),
            self.n_err.load(Ordering::Relaxed),
            self.n_sig.load(Ordering::Relaxed),
            self.last_reply_serial.load(Ordering::Relaxed),
            self.last_frame_len.load(Ordering::Relaxed),
            self.raw_in_len.load(Ordering::Relaxed),
            self.ready_out_len.load(Ordering::Relaxed),
        )
    }
}

async fn write_all_async(stream: &tokio::net::UnixStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match stream.try_write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "zero-byte write during SASL auth on systemd private socket",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => stream.writable().await?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn read_sasl_line_async(stream: &tokio::net::UnixStream) -> Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        match stream.try_read(&mut byte) {
            Ok(0) => {
                return Err(anyhow::Error::new(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during SASL auth on systemd private socket",
                )));
            }
            Ok(_) => {
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
                ensure!(
                    buf.len() < MAX_SASL_LINE_BYTES,
                    "SASL auth reply exceeded {MAX_SASL_LINE_BYTES} bytes"
                );
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                stream
                    .readable()
                    .await
                    .context("waiting for SASL auth reply on systemd private socket")?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context("reading SASL auth reply from systemd private socket"));
            }
        }
    }
    String::from_utf8(buf).context("decoding SASL auth reply as UTF-8")
}

/// Async helper connecting to `/run/systemd/private` and completing D-Bus SASL
/// `EXTERNAL` authentication so the caller can wrap connect + SASL + zbus build
/// under ONE single `tokio::time::timeout` deadline (`S14`).
pub async fn connect_systemd_private_async(
    socket_path: &Path,
) -> Result<(SystemdPrivateSocket, String, Arc<P2pTelemetry>)> {
    let stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("connecting to '{}'", socket_path.display()))?;

    let uid_str = getuid().as_raw().to_string();
    let uid_hex = hex::encode(uid_str.as_bytes());
    write_all_async(&stream, format!("\0AUTH EXTERNAL {uid_hex}\r\n").as_bytes())
        .await
        .context("sending SASL EXTERNAL auth to systemd private socket")?;

    let line = read_sasl_line_async(&stream).await?;
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let guid = trimmed
        .strip_prefix("OK ")
        .with_context(|| format!("unexpected SASL reply from systemd private socket: '{trimmed}'"))?
        .trim()
        .to_string();
    ensure!(
        guid.len() == 32 && guid.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid server GUID '{guid}' from systemd private socket"
    );

    // Pipeline NEGOTIATE_UNIX_FD + BEGIN in a single atomic write and wait for
    // the server's AGREE_UNIX_FD (or ERROR) reply, matching zbus's standard
    // client handshake so sd-bus enters BUS_RUNNING with an empty auth rbuffer.
    write_all_async(&stream, b"NEGOTIATE_UNIX_FD\r\nBEGIN\r\n")
        .await
        .context("sending SASL NEGOTIATE_UNIX_FD + BEGIN to systemd private socket")?;

    let neg_line = read_sasl_line_async(&stream).await?;
    let neg_trimmed = neg_line.trim_end_matches(['\r', '\n']);
    ensure!(
        neg_trimmed == "AGREE_UNIX_FD" || neg_trimmed.starts_with("ERROR"),
        "unexpected SASL NEGOTIATE_UNIX_FD reply from systemd private socket: '{neg_trimmed}'"
    );

    let telemetry = Arc::new(P2pTelemetry::default());
    Ok((
        SystemdPrivateSocket {
            stream: Arc::new(stream),
            telemetry: Arc::clone(&telemetry),
        },
        guid,
        telemetry,
    ))
}

/// Connects to `/run/systemd/private`, completes D-Bus SASL `EXTERNAL`
/// authentication strictly within `timeout` (`S14`), and returns
/// `(SystemdPrivateSocket, server_guid, telemetry)`.
#[cfg(test)]
pub fn connect_systemd_private(
    socket_path: &Path,
    timeout: Duration,
) -> Result<(SystemdPrivateSocket, String, Arc<P2pTelemetry>)> {
    zbus::block_on(async {
        tokio::time::timeout(timeout, connect_systemd_private_async(socket_path))
            .await
            .map_err(|_| {
                anyhow!(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "timed out connecting/authenticating '{}' after {timeout:?}",
                        socket_path.display()
                    ),
                ))
            })?
    })
}

#[derive(Debug)]
pub struct SystemdPrivateSocket {
    stream: Arc<tokio::net::UnixStream>,
    telemetry: Arc<P2pTelemetry>,
}

impl Socket for SystemdPrivateSocket {
    type ReadHalf = SystemdPrivateReadHalf;
    type WriteHalf = SystemdPrivateWriteHalf;

    fn split(self) -> Split<Self::ReadHalf, Self::WriteHalf> {
        Split::new(
            SystemdPrivateReadHalf {
                stream: Arc::clone(&self.stream),
                telemetry: Arc::clone(&self.telemetry),
                raw_in: VecDeque::new(),
                ready_out: VecDeque::new(),
            },
            SystemdPrivateWriteHalf {
                stream: self.stream,
                telemetry: self.telemetry,
            },
        )
    }
}

#[derive(Debug)]
pub struct SystemdPrivateReadHalf {
    stream: Arc<tokio::net::UnixStream>,
    telemetry: Arc<P2pTelemetry>,
    raw_in: VecDeque<u8>,
    ready_out: VecDeque<u8>,
}

impl SystemdPrivateReadHalf {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.stream.try_read(buf) {
                Ok(n) => {
                    self.telemetry
                        .bytes_recv
                        .fetch_add(n as u64, Ordering::Relaxed);
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.stream.readable().await?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    async fn read_exact_raw(&mut self, needed: usize) -> io::Result<Vec<u8>> {
        let mut scratch = [0u8; 4096];
        while self.raw_in.len() < needed {
            let n = self.read_chunk(&mut scratch).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF on systemd private p2p socket",
                ));
            }
            self.raw_in.extend(&scratch[..n]);
            self.telemetry
                .raw_in_len
                .store(self.raw_in.len() as u64, Ordering::Relaxed);
        }
        let mut out = Vec::with_capacity(needed);
        for _ in 0..needed {
            out.push(self.raw_in.pop_front().expect("checked length"));
        }
        self.telemetry
            .raw_in_len
            .store(self.raw_in.len() as u64, Ordering::Relaxed);
        Ok(out)
    }

    async fn fill_one_normalized_frame(&mut self) -> io::Result<bool> {
        let mut scratch = [0u8; 4096];
        while self.raw_in.len() < DBUS_PRIMARY_HEADER_LEN {
            let n = self.read_chunk(&mut scratch).await?;
            if n == 0 {
                if self.raw_in.is_empty() {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated D-Bus header on systemd private p2p socket",
                ));
            }
            self.raw_in.extend(&scratch[..n]);
            self.telemetry
                .raw_in_len
                .store(self.raw_in.len() as u64, Ordering::Relaxed);
        }

        let mut header = [0u8; DBUS_PRIMARY_HEADER_LEN];
        for (i, slot) in header.iter_mut().enumerate() {
            *slot = self.raw_in[i];
        }
        let total_len = dbus_frame_total_len(&header).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid D-Bus frame header: {e}"),
            )
        })?;
        let mut frame = self.read_exact_raw(total_len).await?;
        let reply_serial = strip_non_unique_p2p_sender(&mut frame);
        match frame[1] {
            1 => {
                self.telemetry.n_call.fetch_add(1, Ordering::Relaxed);
            }
            2 => {
                self.telemetry.n_ret.fetch_add(1, Ordering::Relaxed);
            }
            3 => {
                self.telemetry.n_err.fetch_add(1, Ordering::Relaxed);
            }
            4 => {
                self.telemetry.n_sig.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        if let Some(rs) = reply_serial {
            self.telemetry
                .last_reply_serial
                .store(u64::from(rs), Ordering::Relaxed);
        }
        self.telemetry
            .last_frame_len
            .store(total_len as u64, Ordering::Relaxed);
        self.telemetry.frames_recv.fetch_add(1, Ordering::Relaxed);
        self.ready_out.extend(frame);
        self.telemetry
            .ready_out_len
            .store(self.ready_out.len() as u64, Ordering::Relaxed);
        Ok(true)
    }
}

#[async_trait::async_trait]
impl ReadHalf for SystemdPrivateReadHalf {
    async fn recvmsg(&mut self, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        if self.ready_out.is_empty() && !self.fill_one_normalized_frame().await? {
            return Ok((0, Vec::new()));
        }
        let count = buf.len().min(self.ready_out.len());
        for slot in buf.iter_mut().take(count) {
            *slot = self.ready_out.pop_front().expect("bounded by len");
        }
        self.telemetry
            .ready_out_len
            .store(self.ready_out.len() as u64, Ordering::Relaxed);
        Ok((count, Vec::new()))
    }

    fn can_pass_unix_fd(&self) -> bool {
        false
    }
}

#[derive(Debug)]
pub struct SystemdPrivateWriteHalf {
    stream: Arc<tokio::net::UnixStream>,
    telemetry: Arc<P2pTelemetry>,
}

#[async_trait::async_trait]
impl WriteHalf for SystemdPrivateWriteHalf {
    async fn sendmsg(&mut self, buffer: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
        if !fds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UNIX FD passing disabled on systemd private p2p socket",
            ));
        }
        if buffer.len() >= 12 && self.telemetry.sent_serial.load(Ordering::Relaxed) == 0 {
            let le = buffer[0] == b'l';
            if let Some(ser) = read_u32(buffer, 8, le) {
                self.telemetry
                    .sent_serial
                    .store(ser as u64, Ordering::Relaxed);
            }
        }
        loop {
            match self.stream.try_write(buffer) {
                Ok(n) => {
                    self.telemetry
                        .bytes_sent
                        .fetch_add(n as u64, Ordering::Relaxed);
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.stream.writable().await?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    async fn close(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn can_pass_unix_fd(&self) -> bool {
        false
    }
}

fn round_up(val: usize, align: usize) -> Option<usize> {
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}

fn read_u32(bytes: &[u8], offset: usize, little_endian: bool) -> Option<usize> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    let val = if little_endian {
        u32::from_le_bytes(slice)
    } else {
        u32::from_be_bytes(slice)
    };
    usize::try_from(val).ok()
}

/// Parses the 16-byte D-Bus primary header and returns the complete message
/// length (`align8(16 + fields_len) + body_len`).
pub(crate) fn dbus_frame_total_len(header: &[u8; DBUS_PRIMARY_HEADER_LEN]) -> Result<usize> {
    let le = match header[0] {
        b'l' => true,
        b'B' => false,
        other => bail!("invalid D-Bus endian marker 0x{other:02x}"),
    };
    let body_len = read_u32(header, 4, le).context("reading D-Bus body_len")?;
    let fields_len = read_u32(header, 12, le).context("reading D-Bus fields_len")?;
    let header_end = DBUS_PRIMARY_HEADER_LEN
        .checked_add(fields_len)
        .and_then(|v| round_up(v, 8))
        .context("D-Bus header length overflow")?;
    let total = header_end
        .checked_add(body_len)
        .context("D-Bus total frame length overflow")?;
    ensure!(
        total <= MAX_DBUS_FRAME_BYTES,
        "D-Bus frame {total} bytes exceeds {MAX_DBUS_FRAME_BYTES} byte limit"
    );
    Ok(total)
}

/// Rewrites `FieldCode::Sender` (`0x07`) to ignored unknown field code `0xFE`
/// in-place ONLY when the sender string is a non-unique name (does not start
/// with `':'`, e.g., systemd's `"org.freedesktop.systemd1"` on p2p sockets).
/// Returns the message's `ReplySerial` (`FieldCode::ReplySerial == 5`) if present.
pub(crate) fn strip_non_unique_p2p_sender(frame: &mut [u8]) -> Option<u32> {
    if frame.len() < DBUS_PRIMARY_HEADER_LEN {
        return None;
    }
    let le = match frame[0] {
        b'l' => true,
        b'B' => false,
        _ => return None,
    };
    let fields_len = read_u32(frame, 12, le)?;
    let fields_end = DBUS_PRIMARY_HEADER_LEN.checked_add(fields_len)?;
    if fields_end > frame.len() {
        return None;
    }

    let mut reply_serial = None;
    let mut pos = DBUS_PRIMARY_HEADER_LEN;
    while pos < fields_end {
        let Some((next, rs)) = inspect_and_advance_header_field(frame, pos, fields_end, le) else {
            return reply_serial;
        };
        if rs.is_some() {
            reply_serial = rs;
        }
        pos = next;
    }
    reply_serial
}

fn inspect_and_advance_header_field(
    frame: &mut [u8],
    pos: usize,
    fields_end: usize,
    le: bool,
) -> Option<(usize, Option<u32>)> {
    let field_start = round_up(pos, 8)?;
    if field_start >= fields_end {
        return Some((fields_end, None));
    }
    let code = frame[field_start];
    let sig_len_pos = field_start.checked_add(1)?;
    let sig_len = usize::from(*frame.get(sig_len_pos)?);
    let sig_start = sig_len_pos + 1;
    let sig_end = sig_start.checked_add(sig_len)?;
    let val_start = sig_end.checked_add(1)?;
    if val_start > fields_end {
        return None;
    }
    let sig = frame[sig_start..sig_end].to_vec();

    match sig.as_slice() {
        b"s" | b"o" => {
            let len_pos = round_up(val_start, 4)?;
            let str_len = read_u32(frame, len_pos, le)?;
            let str_start = len_pos + 4;
            let str_end = str_start.checked_add(str_len)?;
            let next = str_end.checked_add(1)?;
            if next > fields_end {
                return None;
            }
            if code == FIELD_CODE_SENDER
                && sig.as_slice() == b"s"
                && let Some(sender) = frame.get(str_start..str_end)
                && !sender.is_empty()
                && sender[0] != b':'
            {
                frame[field_start] = FIELD_CODE_IGNORED_UNKNOWN;
            }
            Some((next, None))
        }
        b"g" => {
            let g_len = usize::from(*frame.get(val_start)?);
            Some((val_start.checked_add(1 + g_len + 1)?, None))
        }
        b"u" | b"i" | b"b" | b"h" => {
            let vpos = round_up(val_start, 4)?;
            let rs = if code == 5 && sig.as_slice() == b"u" {
                read_u32(frame, vpos, le).and_then(|v| u32::try_from(v).ok())
            } else {
                None
            };
            Some((vpos.checked_add(4)?, rs))
        }
        b"y" => Some((val_start.checked_add(1)?, None)),
        b"n" | b"q" => Some((round_up(val_start, 2)?.checked_add(2)?, None)),
        b"x" | b"t" | b"d" => Some((round_up(val_start, 8)?.checked_add(8)?, None)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn build_test_frame(sender: &str, little_endian: bool) -> Vec<u8> {
        // Field 5: ReplySerial (u32 = 1)
        let mut fields = vec![5u8, 1u8, b'u', 0u8];
        let reply_bytes = if little_endian {
            1u32.to_le_bytes()
        } else {
            1u32.to_be_bytes()
        };
        fields.extend_from_slice(&reply_bytes);

        // Align next struct to 8 bytes.
        while fields.len() % 8 != 0 {
            fields.push(0);
        }

        // Field 7: Sender (string)
        fields.push(FIELD_CODE_SENDER);
        fields.push(1u8);
        fields.push(b's');
        fields.push(0u8);
        let slen = u32::try_from(sender.len()).unwrap();
        fields.extend_from_slice(&if little_endian {
            slen.to_le_bytes()
        } else {
            slen.to_be_bytes()
        });
        fields.extend_from_slice(sender.as_bytes());
        fields.push(0u8);

        let fields_len = u32::try_from(fields.len()).unwrap();
        let body = b"body-payload";
        let body_len = u32::try_from(body.len()).unwrap();

        let mut frame = Vec::new();
        frame.push(if little_endian { b'l' } else { b'B' });
        frame.push(2u8); // METHOD_RETURN
        frame.push(0u8);
        frame.push(1u8); // protocol version 1
        frame.extend_from_slice(&if little_endian {
            body_len.to_le_bytes()
        } else {
            body_len.to_be_bytes()
        });
        frame.extend_from_slice(&if little_endian {
            42u32.to_le_bytes()
        } else {
            42u32.to_be_bytes()
        });
        frame.extend_from_slice(&if little_endian {
            fields_len.to_le_bytes()
        } else {
            fields_len.to_be_bytes()
        });
        frame.extend_from_slice(&fields);
        while frame.len() % 8 != 0 {
            frame.push(0);
        }
        frame.extend_from_slice(body);
        frame
    }

    #[test]
    fn normalizes_well_known_systemd_sender_and_preserves_unique_sender() {
        for le in [true, false] {
            let mut frame = build_test_frame("org.freedesktop.systemd1", le);
            let hdr: [u8; 16] = frame[..16].try_into().unwrap();
            assert_eq!(dbus_frame_total_len(&hdr).unwrap(), frame.len());

            // Offset of Sender field: 16 + 8 = 24.
            assert_eq!(frame[24], FIELD_CODE_SENDER);
            strip_non_unique_p2p_sender(&mut frame);
            assert_eq!(
                frame[24], FIELD_CODE_IGNORED_UNKNOWN,
                "well-known sender must be rewritten to ignored unknown field (le={le})"
            );
            assert!(frame.ends_with(b"body-payload"));

            // Genuine unique name ':1.42' must remain untouched.
            let mut unique_frame = build_test_frame(":1.42", le);
            strip_non_unique_p2p_sender(&mut unique_frame);
            assert_eq!(unique_frame[24], FIELD_CODE_SENDER);
        }
    }

    fn build_object_path_reply(reply_serial: u32, sender: &str, obj_path: &str) -> Vec<u8> {
        let mut fields = vec![5u8, 1u8, b'u', 0u8];
        fields.extend_from_slice(&reply_serial.to_le_bytes());
        while fields.len() % 8 != 0 {
            fields.push(0);
        }
        // Field 7: Sender = "org.freedesktop.systemd1" (well-known p2p sender!)
        fields.extend_from_slice(&[FIELD_CODE_SENDER, 1, b's', 0]);
        fields.extend_from_slice(&(u32::try_from(sender.len()).unwrap()).to_le_bytes());
        fields.extend_from_slice(sender.as_bytes());
        fields.push(0);
        while fields.len() % 8 != 0 {
            fields.push(0);
        }
        // Field 8: Signature = "o"
        fields.extend_from_slice(&[8, 1, b'g', 0, 1, b'o', 0]);

        let mut body = Vec::new();
        body.extend_from_slice(&(u32::try_from(obj_path.len()).unwrap()).to_le_bytes());
        body.extend_from_slice(obj_path.as_bytes());
        body.push(0);

        let mut frame = vec![b'l', 2, 0, 1];
        frame.extend_from_slice(&(u32::try_from(body.len()).unwrap()).to_le_bytes());
        frame.extend_from_slice(&99u32.to_le_bytes());
        frame.extend_from_slice(&(u32::try_from(fields.len()).unwrap()).to_le_bytes());
        frame.extend_from_slice(&fields);
        while frame.len() % 8 != 0 {
            frame.push(0);
        }
        frame.extend_from_slice(&body);
        frame
    }

    fn serve_mock_systemd_private(listener: std::os::unix::net::UnixListener, iterations: usize) {
        use std::io::{BufRead, BufReader};

        for iter in 0..iterations {
            let (mut conn, _) = listener.accept().unwrap();
            let mut zero = [0u8; 1];
            conn.read_exact(&mut zero).unwrap();
            assert_eq!(zero[0], 0);
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).unwrap();
            assert!(auth_line.starts_with("AUTH EXTERNAL "));
            conn.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .unwrap();
            let mut neg_line = String::new();
            reader.read_line(&mut neg_line).unwrap();
            assert_eq!(neg_line, "NEGOTIATE_UNIX_FD\r\n");
            let mut begin_line = String::new();
            reader.read_line(&mut begin_line).unwrap();
            assert_eq!(begin_line, "BEGIN\r\n");
            conn.write_all(b"AGREE_UNIX_FD\r\n").unwrap();
            conn.flush().unwrap();

            for expected_path in [
                "/org/freedesktop/systemd1/unit/m1_2dprobe_2eservice",
                "/org/freedesktop/systemd1/unit/multi_2duser_2etarget",
            ] {
                let mut hdr = [0u8; 16];
                reader.read_exact(&mut hdr).unwrap();
                let req_serial = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
                let total = dbus_frame_total_len(&hdr).unwrap();
                let mut rest = vec![0u8; total - 16];
                reader.read_exact(&mut rest).unwrap();

                let reply =
                    build_object_path_reply(req_serial, "org.freedesktop.systemd1", expected_path);
                if iter % 3 == 0 {
                    conn.write_all(&reply[..10]).unwrap();
                    conn.flush().unwrap();
                    conn.write_all(&reply[10..]).unwrap();
                } else {
                    conn.write_all(&reply).unwrap();
                }
                conn.flush().unwrap();
            }
        }
    }

    #[test]
    fn zbus_p2p_roundtrip_handles_systemd_well_known_sender() {
        use std::os::unix::net::UnixListener;
        use std::path::PathBuf;
        use std::thread;

        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-switch-test-tmp")
        };
        std::fs::create_dir_all(&base).unwrap();
        let sock_path = base.join(format!("p2p-mock-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(sock_path.clone());

        let listener = UnixListener::bind(&sock_path).unwrap();
        let iterations = 40usize;
        let server = thread::spawn(move || serve_mock_systemd_private(listener, iterations));

        for _ in 0..iterations {
            let (sock, guid, telemetry) =
                connect_systemd_private(&sock_path, Duration::from_secs(5)).unwrap();
            let guid = zbus::Guid::try_from(guid.as_str()).unwrap().to_owned();
            let zconn = zbus::blocking::connection::Builder::authenticated_socket(sock, guid)
                .unwrap()
                .p2p()
                .method_timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            for (unit, expected_path) in [
                (
                    "m1-probe.service",
                    "/org/freedesktop/systemd1/unit/m1_2dprobe_2eservice",
                ),
                (
                    "multi-user.target",
                    "/org/freedesktop/systemd1/unit/multi_2duser_2etarget",
                ),
            ] {
                let reply = zconn
                    .call_method(
                        None::<&str>,
                        "/org/freedesktop/systemd1",
                        Some("org.freedesktop.systemd1.Manager"),
                        "LoadUnit",
                        &(unit,),
                    )
                    .unwrap();
                let obj: zbus::zvariant::OwnedObjectPath = reply.body().deserialize().unwrap();
                assert_eq!(obj.as_str(), expected_path);
            }
            assert!(telemetry.frames_recv.load(Ordering::Relaxed) >= 2);
        }
        server.join().unwrap();
    }

    #[test]
    fn stalled_p2p_sasl_connect_times_out_within_bounded_deadline() {
        use std::os::unix::net::UnixListener;
        use std::path::PathBuf;
        use std::time::Instant;

        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-switch-test-tmp")
        };
        std::fs::create_dir_all(&base).unwrap();
        let sock_path = base.join(format!("p2p-stall-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(sock_path.clone());

        let _listener = UnixListener::bind(&sock_path).unwrap();
        let start = Instant::now();
        let err = connect_systemd_private(&sock_path, Duration::from_millis(150)).unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "connect_systemd_private exceeded bounded deadline: {elapsed:?}"
        );
        let io_err = err
            .chain()
            .find_map(|c| c.downcast_ref::<io::Error>())
            .expect("must preserve typed io::Error");
        assert_eq!(io_err.kind(), io::ErrorKind::TimedOut);
    }
}
