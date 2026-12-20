//! Newline-delimited JSON protocol over a Unix domain socket.
//!
//! A request is `{ "id"?: <json>, "op": "<name>", "params"?: <json> }`.
//! A response echoes `id` when present and carries either `result` with
//! `ok: true` or `error: { kind, message }` with `ok: false`.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub op: String,
    #[serde(default)]
    pub params: Value,
    /// Optional caller credential for daemons that require authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ApiError {
    pub kind: String,
    pub message: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Response {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl Request {
    pub fn new(op: &str, params: Value) -> Self {
        Self {
            id: None,
            op: op.to_string(),
            params,
            auth: None,
        }
    }

    pub fn with_id(mut self, id: Value) -> Self {
        self.id = Some(id);
        self
    }

    pub fn with_auth(mut self, auth: impl Into<String>) -> Self {
        self.auth = Some(auth.into());
        self
    }
}

impl Response {
    pub fn success(id: Option<Value>, result: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn failure(id: Option<Value>, kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(ApiError {
                kind: kind.into(),
                message: message.into(),
            }),
        }
    }

    pub fn into_result(self) -> Result<Value> {
        if self.ok {
            Ok(self.result.unwrap_or(Value::Null))
        } else {
            let error = self.error.unwrap_or(ApiError {
                kind: "error".into(),
                message: "request failed".into(),
            });
            Err(Error::Api {
                kind: error.kind,
                message: error.message,
            })
        }
    }
}

pub fn encode_line<T: Serialize>(message: &T) -> Result<String> {
    let mut line = serde_json::to_string(message)?;
    line.push('\n');
    Ok(line)
}

pub fn parse_request(line: &str) -> Result<Request> {
    serde_json::from_str(line.trim()).map_err(Error::Json)
}

/// Send one request to a daemon and read one response line.
pub fn call(socket: &Path, request: &Request) -> Result<Response> {
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        Error::Io(std::io::Error::new(
            e.kind(),
            format!("connect {}: {e}", socket.display()),
        ))
    })?;
    let line = encode_line(request)?;
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    let read = reader.read_line(&mut response_line)?;
    if read == 0 {
        return Err(Error::InvalidInput(
            "daemon closed the connection without a response".into(),
        ));
    }
    let response: Response = serde_json::from_str(response_line.trim())?;
    Ok(response)
}

/// Convenience helper returning just the result payload or a structured error.
pub fn call_value(socket: &Path, op: &str, params: Value) -> Result<Value> {
    call(socket, &Request::new(op, params))?.into_result()
}

/// Send a request with an optional daemon auth token.
pub fn call_value_with_auth(
    socket: &Path,
    op: &str,
    params: Value,
    auth: Option<&str>,
) -> Result<Value> {
    let request = match auth {
        Some(token) => Request::new(op, params).with_auth(token),
        None => Request::new(op, params),
    };
    call(socket, &request)?.into_result()
}

pub fn error_payload(kind: &str, message: &str) -> Value {
    json!({ "error": { "kind": kind, "message": message } })
}
