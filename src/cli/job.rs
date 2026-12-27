//! `job`: queue, inspect, finish and cancel jobs.

use super::shared::{needs, print_pretty};
use crate::args::{self, take_parsed, take_value};
use crate::client::Client;
use crate::codec::b64_encode;
use crate::error::{Error, Result};
use serde_json::json;
use std::fs;

pub(super) fn job_command(client: &mut Client, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("add") => job_add(client, &args[1..]),
        Some("list") => print_pretty(&client.call("job.list", json!({}))?),
        Some("show") => {
            let id = needs(args, 1, "job show needs an id")?;
            print_pretty(&client.call("job.show", json!({ "id": id }))?)
        }
        Some("start") => {
            let now = args::now_from_args(&args[1..])?;
            print_pretty(&client.call("job.start", json!({ "now": now }))?)
        }
        Some("run-next") => {
            let now = args::now_from_args(&args[1..])?;
            print_pretty(&client.call("run.next", json!({ "now": now }))?)
        }
        Some("finish") => job_finish(client, &args[1..]),
        Some("cancel") => job_cancel(client, &args[1..]),
        _ => Err(Error::InvalidInput(
            "usage: job add|list|show|start|run-next|finish|cancel ...".into(),
        )),
    }
}

fn job_add(client: &mut Client, args: &[String]) -> Result<()> {
    let existing = args::job_ids(&client.call("job.list", json!({}))?);
    let spec = args::parse_job_add(args, &existing)?;
    let job = client.call("job.add", json!({ "job": spec }))?;
    print_pretty(&job)
}

fn job_finish(client: &mut Client, args: &[String]) -> Result<()> {
    let id = needs(args, 0, "job finish needs an id")?;
    let mut success: Option<bool> = None;
    let mut exit: Option<i32> = None;
    let mut output_file: Option<String> = None;
    let mut error: Option<String> = None;
    let mut now: Option<u64> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--success" => success = Some(true),
            "--fail" => success = Some(false),
            "--exit" => exit = Some(take_parsed(args, &mut i, "--exit")?),
            "--output-file" => output_file = Some(take_value(args, &mut i, "--output-file")?),
            "--error" => error = Some(take_value(args, &mut i, "--error")?),
            "--now" => now = Some(take_parsed(args, &mut i, "--now")?),
            other => {
                return Err(Error::InvalidInput(format!(
                    "unknown job finish option {other}"
                )))
            }
        }
        i += 1;
    }
    let success = success
        .ok_or_else(|| Error::InvalidInput("job finish needs --success or --fail".into()))?;
    let output = match output_file {
        Some(path) => {
            let bytes = fs::read(path)?;
            let hash = client.call("cas.put", json!({ "data": b64_encode(&bytes) }))?;
            Some(hash)
        }
        None => None,
    };
    let job = client.call(
        "job.finish",
        json!({
            "id": id,
            "success": success,
            "exit_code": exit,
            "output": output,
            "error": error,
            "now": now
        }),
    )?;
    print_pretty(&job)
}

fn job_cancel(client: &mut Client, args: &[String]) -> Result<()> {
    let id = needs(args, 0, "job cancel needs an id")?;
    let mut reason: Option<String> = None;
    let mut now: Option<u64> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--reason" => reason = Some(take_value(args, &mut i, "--reason")?),
            "--now" => now = Some(take_parsed(args, &mut i, "--now")?),
            other => {
                return Err(Error::InvalidInput(format!(
                    "unknown job cancel option {other}"
                )))
            }
        }
        i += 1;
    }
    let job = client.call(
        "job.cancel",
        json!({ "id": id, "reason": reason, "now": now }),
    )?;
    print_pretty(&job)
}
