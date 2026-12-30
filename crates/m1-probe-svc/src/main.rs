use std::env;
use std::fs;
use std::io::{self, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut socket: Option<PathBuf> = None;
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

    let Some(socket) = socket else {
        eprintln!("usage: m1-probe-svc --socket <path> [--message <text>]");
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

pub fn serve(socket: &Path, message: &str) -> io::Result<()> {
    if let Some(parent) = socket.parent() {
        fs::create_dir_all(parent)?;
    }
    if socket.exists() {
        fs::remove_file(socket)?;
    }

    let listener = UnixListener::bind(socket)?;
    let response = format!("{}\n", payload(message));
    for stream in listener.incoming() {
        let mut stream = stream?;
        let _ = stream.write_all(response.as_bytes());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::thread;

    #[test]
    fn unix_socket_serves_configured_message() {
        let dir = env::temp_dir().join(format!("loam-m1-probe-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        let sock = dir.join("probe.sock");
        let _ = fs::remove_file(&sock);

        let listener = UnixListener::bind(&sock).expect("bind");
        let expected = format!("{}\n", payload("test-m1-msg"));
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream.write_all(expected.as_bytes()).expect("write");
        });

        let mut client = UnixStream::connect(&sock).expect("connect");
        let mut got = String::new();
        client.read_to_string(&mut got).expect("read");
        server.join().expect("server thread");

        let parsed: serde_json::Value = serde_json::from_str(got.trim()).expect("json");
        assert_eq!(parsed["service"], "m1-probe-svc");
        assert_eq!(parsed["message"], "test-m1-msg");

        let _ = fs::remove_dir_all(&dir);
    }
}
