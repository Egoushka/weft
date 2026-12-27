//! `model` and `trace`: the signed registry and its records.

use super::shared::{needs, print_pretty, read_json_input};
use crate::args::{take_parsed, take_value};
use crate::client::Client;
use crate::error::{Error, Result};
use serde_json::{json, Value};

pub(super) fn model_command(client: &mut Client, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("register") => {
            let path = args.get(1);
            let spec = read_json_input(path)?;
            print_pretty(&client.call("model.register", json!({ "spec": spec }))?)
        }
        Some("list") => print_pretty(&client.call("model.list", json!({}))?),
        Some("pointers") => print_pretty(&client.call("model.pointers", json!({}))?),
        Some("show") => {
            let id = needs(args, 1, "model show needs an id")?;
            print_pretty(&client.call("model.show", json!({ "id": id }))?)
        }
        Some("stage") => {
            let id = needs(args, 1, "model stage needs an id")?;
            let mut status: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--status" => status = Some(take_value(args, &mut i, "--status")?),
                    other if !other.starts_with("--") && status.is_none() => {
                        status = Some(other.to_string());
                    }
                    other => {
                        return Err(Error::InvalidInput(format!(
                            "unknown model stage option {other}"
                        )))
                    }
                }
                i += 1;
            }
            let status = status
                .ok_or_else(|| Error::InvalidInput("model stage needs a status".into()))?;
            print_pretty(&client.call("model.stage", json!({ "id": id, "status": status }))?)
        }
        Some("promote") => {
            let id = needs(args, 1, "model promote needs an id")?;
            let reason = reason_option(&args[2..])?;
            print_pretty(&client.call("model.promote", json!({ "id": id, "reason": reason }))?)
        }
        Some("rollback") => {
            let role = needs(args, 1, "model rollback needs a role")?;
            let reason = reason_option(&args[2..])?;
            print_pretty(&client.call("model.rollback", json!({ "role": role, "reason": reason }))?)
        }
        Some("demote") => {
            let id = needs(args, 1, "model demote needs an id")?;
            let reason = reason_option(&args[2..])?;
            print_pretty(&client.call("model.demote", json!({ "id": id, "reason": reason }))?)
        }
        _ => Err(Error::InvalidInput(
            "usage: model register [FILE|-] | list | pointers | show ID | stage ID STATUS | promote ID [--reason TEXT] | rollback ROLE [--reason TEXT] | demote ID [--reason TEXT]".into(),
        )),
    }
}

fn reason_option(args: &[String]) -> Result<Option<String>> {
    let mut reason: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--reason" => reason = Some(take_value(args, &mut i, "--reason")?),
            other => {
                return Err(Error::InvalidInput(format!(
                    "unknown option {other}; expected --reason TEXT"
                )))
            }
        }
        i += 1;
    }
    Ok(reason)
}

pub(super) fn trace_command(client: &mut Client, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("record") => {
            let path = args.get(1);
            let trace = read_json_input(path)?;
            print_pretty(&client.call("trace.record", json!({ "trace": trace }))?)
        }
        Some("list") => {
            let mut params = serde_json::Map::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--role" => {
                        params.insert(
                            "role".into(),
                            Value::String(take_value(args, &mut i, "--role")?),
                        );
                    }
                    "--verified" => {
                        params.insert("verified".into(), Value::Bool(true));
                    }
                    "--unverified" => {
                        params.insert("verified".into(), Value::Bool(false));
                    }
                    "--limit" => {
                        let limit: u64 = take_parsed(args, &mut i, "--limit")?;
                        params.insert("limit".into(), json!(limit));
                    }
                    other => {
                        return Err(Error::InvalidInput(format!(
                            "unknown trace list option {other}"
                        )))
                    }
                }
                i += 1;
            }
            print_pretty(&client.call("trace.list", Value::Object(params))?)
        }
        Some("show") => {
            let id = needs(args, 1, "trace show needs an id")?;
            print_pretty(&client.call("trace.show", json!({ "id": id }))?)
        }
        Some("stats") => print_pretty(&client.call("trace.stats", json!({}))?),
        _ => Err(Error::InvalidInput(
            "usage: trace record [FILE|-] | list [--role ROLE] [--verified|--unverified] [--limit N] | show ID | stats".into(),
        )),
    }
}
