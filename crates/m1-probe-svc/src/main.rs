use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let mut socket: Option<PathBuf> = None;
    let mut query_socket: Option<PathBuf> = None;
    let mut expect_msg_file: Option<PathBuf> = None;
    let mut message = String::from("hello-from-m1");

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                let Some(val) = args.next() else {
                    eprintln!("--socket requires a path");
                    return ExitCode::from(2);
                };
                socket = Some(PathBuf::from(val));
            }
            "--query" => {
                let Some(val) = args.next() else {
                    eprintln!("--query requires a path");
                    return ExitCode::from(2);
                };
                query_socket = Some(PathBuf::from(val));
            }
            "--expect-message-file" => {
                let Some(val) = args.next() else {
                    eprintln!("--expect-message-file requires a path");
                    return ExitCode::from(2);
                };
                expect_msg_file = Some(PathBuf::from(val));
            }
            "--message" => {
                let Some(val) = args.next() else {
                    eprintln!("--message requires a value");
                    return ExitCode::from(2);
                };
                message = val;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if let Some(q) = query_socket {
        match query(&q, Duration::from_secs(5)) {
            Ok(resp) => {
                if let Some(exp_path) = expect_msg_file {
                    match verify_response_against_file(&resp, &exp_path) {
                        Ok(json_msg) => {
                            println!("{json_msg}");
                            return ExitCode::SUCCESS;
                        }
                        Err(err) => {
                            eprintln!("m1-probe-svc --query verification failed: {err}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
                print!("{resp}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("m1-probe-svc --query: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(socket) = socket else {
        eprintln!(
            "usage:\n  m1-probe-svc --socket <path> [--message <text>]\n  m1-probe-svc --query <path> [--expect-message-file <path>]"
        );
        return ExitCode::from(2);
    };

    if let Err(err) = serve(&socket, &message) {
        eprintln!("m1-probe-svc: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

pub fn payload(message: &str) -> String {
    serde_json::json!({
        "service": "m1-probe-svc",
        "version": env!("CARGO_PKG_VERSION"),
        "message": message,
    })
    .to_string()
}

pub fn verify_response_json(raw: &str, expected_message: &str) -> Result<String, String> {
    let parsed: serde_json::Value =
        serde_json::from_str(raw.trim()).map_err(|e| format!("invalid JSON response: {e}"))?;
    if parsed.get("service").and_then(serde_json::Value::as_str) != Some("m1-probe-svc") {
        return Err("response service field mismatch".into());
    }
    let msg = parsed
        .get("message")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "response missing string message field".to_string())?;
    if msg != expected_message {
        return Err(format!(
            "response message '{msg}' != expected '{expected_message}'"
        ));
    }
    serde_json::to_string(msg).map_err(|e| format!("json encode failed: {e}"))
}

fn verify_response_against_file(raw: &str, expected_file: &Path) -> Result<String, String> {
    let expected = fs::read_to_string(expected_file)
        .map_err(|e| format!("reading {}: {e}", expected_file.display()))?;
    verify_response_json(raw, &expected)
}

pub fn serve_stream(stream: &mut UnixStream, message: &str) -> io::Result<()> {
    let response = format!("{}\n", payload(message));
    stream.write_all(response.as_bytes())
}

pub fn read_stream(stream: &mut UnixStream) -> io::Result<String> {
    let mut got = String::new();
    stream.read_to_string(&mut got)?;
    Ok(got)
}

pub fn serve(socket: &Path, message: &str) -> io::Result<()> {
    if let Some(parent) = socket.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(socket) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("refusing to unlink non-socket path {}", socket.display()),
                ));
            }
            fs::remove_file(socket)?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let listener = UnixListener::bind(socket)?;
    for stream in listener.incoming() {
        let mut stream = stream?;
        let _ = serve_stream(&mut stream, message);
    }
    Ok(())
}

pub fn query(socket: &Path, timeout: Duration) -> io::Result<String> {
    let deadline = Instant::now() + timeout;
    loop {
        match UnixStream::connect(socket) {
            Ok(mut stream) => return read_stream(&mut stream),
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn unix_socket_serves_and_verifies_messages_with_special_chars() {
        let msg = "hello \"world\" 100% $USER \\ok";
        let (mut server_stream, mut client_stream) = UnixStream::pair().expect("socketpair");
        let server = thread::spawn(move || {
            serve_stream(&mut server_stream, msg).expect("write");
            drop(server_stream);
        });

        let got = read_stream(&mut client_stream).expect("read");
        server.join().expect("server thread");

        let json_literal = verify_response_json(&got, msg).expect("verified");
        let decoded: String = serde_json::from_str(&json_literal).expect("valid json string");
        assert_eq!(decoded, msg);
        assert!(verify_response_json(&got, "other").is_err());
    }
}
