//! Unix-socket daemon: one JSON request per line, one JSON response per line.
//! State changes are serialized through a mutex around the kernel.

use crate::error::{Error, Result};
use crate::kernel::Kernel;
use crate::ops;
use crate::protocol::{encode_line, Request, Response};
use serde_json::json;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

/// Serve until the process is stopped. Removes a stale socket file first but
/// refuses to steal a socket that is still accepting connections.
pub fn serve(dir: &Path, socket: &Path) -> Result<()> {
    serve_with_workspace(dir, dir, socket)
}

pub fn serve_with_workspace(dir: &Path, workspace: &Path, socket: &Path) -> Result<()> {
    if let Some(parent) = socket.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if socket.exists() {
        if UnixStream::connect(socket).is_ok() {
            return Err(Error::InvalidInput(format!(
                "socket {} is already in use",
                socket.display()
            )));
        }
        let metadata = fs::symlink_metadata(socket)?;
        if metadata.file_type().is_socket() {
            fs::remove_file(socket)?;
        } else {
            return Err(Error::InvalidInput(format!(
                "{} exists and is not a socket",
                socket.display()
            )));
        }
    }
    let kernel = Arc::new(Mutex::new(Kernel::open_with_workspace(dir, workspace)?));
    let listener = UnixListener::bind(socket)?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "listening": socket,
            "dir": dir,
            "workspace": workspace
        }))?
    );
    std::io::stdout().flush()?;
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let kernel = Arc::clone(&kernel);
                thread::spawn(move || handle_connection(stream, kernel));
            }
            Err(error) => eprintln!("weft serve: accept failed: {error}"),
        }
    }
    Ok(())
}

/// Handle one connection's request lines until EOF or a write failure.
pub fn handle_connection(stream: UnixStream, kernel: Arc<Mutex<Kernel>>) {
    let mut writer = match stream.try_clone() {
        Ok(writer) => writer,
        Err(_) => return,
    };
    let reader = BufReader::new(stream);
    for line in reader.lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Request>(&line) {
            Ok(request) => dispatch_request(&kernel, request),
            Err(error) => Response::failure(None, "invalid_request", error.to_string()),
        };
        let encoded = match encode_line(&response) {
            Ok(text) => text,
            Err(_) => break,
        };
        if writer.write_all(encoded.as_bytes()).is_err() || writer.flush().is_err() {
            break;
        }
    }
}

fn dispatch_request(kernel: &Arc<Mutex<Kernel>>, request: Request) -> Response {
    let id = request.id.clone();
    let mut guard = match kernel.lock() {
        Ok(guard) => guard,
        Err(_) => return Response::failure(id, "poisoned", "kernel state lock poisoned"),
    };
    match ops::dispatch(&mut guard, &request.op, request.params) {
        Ok(result) => Response::success(id, result),
        Err(error) => Response::failure(id, error.kind(), error.to_string()),
    }
}
