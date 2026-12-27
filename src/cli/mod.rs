mod help;
mod job;
mod local;
mod registry;
mod shared;
mod store;

use crate::args::{self, take_value};
use crate::client::Client;
use crate::console;
use crate::error::{Error, Result};
use crate::server;
use help::print_help;
use job::job_command;
use local::{keygen_command, manifest_command};
use registry::{model_command, trace_command};
use serde_json::json;
use shared::print_pretty;
use std::path::{Path, PathBuf};
use store::{cap_command, cas_command};

pub fn run(args: Vec<String>) -> Result<()> {
    let (globals, rest) = args::split_global(args)?;
    if rest.is_empty()
        || matches!(
            rest.first().map(String::as_str),
            Some("help" | "--help" | "-h")
        )
    {
        print_help();
        return Ok(());
    }
    let dir = Path::new(&globals.dir);
    let workspace = globals.workspace.as_deref();
    match rest[0].as_str() {
        "serve" => {
            let socket = serve_socket(&rest[1..], globals.socket)?;
            server::serve_with_workspace(dir, workspace.unwrap_or(dir), &socket)
        }
        "console" => {
            let client = Client::open_with_workspace(dir, workspace, globals.socket.as_deref())?;
            console::run(client)
        }
        "keygen" => keygen_command(&rest[1..]),
        "manifest" => manifest_command(dir, &rest[1..]),
        _ => {
            let mut client =
                Client::open_with_workspace(dir, workspace, globals.socket.as_deref())?;
            command(&mut client, &rest)
        }
    }
}

fn serve_socket(args: &[String], global: Option<PathBuf>) -> Result<PathBuf> {
    let mut socket = global;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => socket = Some(PathBuf::from(take_value(args, &mut i, "--socket")?)),
            other => return Err(Error::InvalidInput(format!("unknown serve option {other}"))),
        }
        i += 1;
    }
    socket.ok_or_else(|| Error::InvalidInput("serve needs --socket PATH".into()))
}

fn command(client: &mut Client, rest: &[String]) -> Result<()> {
    match rest[0].as_str() {
        "init" => print_pretty(&client.call("init", json!({}))?),
        "status" => print_pretty(&client.call("status", json!({}))?),
        "identity" => print_pretty(&client.call("identity", json!({}))?),
        "verify" => print_pretty(&client.call("verify", json!({}))?),
        "log" => {
            let events = client.call("log", json!({}))?;
            if let Some(items) = events.as_array() {
                for event in items {
                    println!("{}", serde_json::to_string(event)?);
                }
            }
            Ok(())
        }
        "cas" => cas_command(client, &rest[1..]),
        "cap" => cap_command(client, &rest[1..]),
        "job" => job_command(client, &rest[1..]),
        "model" => model_command(client, &rest[1..]),
        "trace" => trace_command(client, &rest[1..]),
        "run-next" => {
            let now = args::now_from_args(&rest[1..])?;
            print_pretty(&client.call("run.next", json!({ "now": now }))?)
        }
        other => Err(Error::InvalidInput(format!(
            "unknown command {other}; run `weft help`"
        ))),
    }
}
