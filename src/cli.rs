use crate::args::{self, parse_value, take_value};
use crate::client::Client;
use crate::codec::{b64_decode, b64_encode};
use crate::console;
use crate::error::{Error, Result};
use crate::ops;
use crate::server;
use crate::sign::{sign_manifest, verify_manifest, Identity};
use crate::Kernel;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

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

fn cas_command(client: &mut Client, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("put") => {
            let bytes = match args.get(1).map(String::as_str) {
                None | Some("-") => {
                    let mut buf = Vec::new();
                    std::io::stdin().read_to_end(&mut buf)?;
                    buf
                }
                Some(path) => fs::read(path)?,
            };
            let hash = client.call("cas.put", json!({ "data": b64_encode(&bytes) }))?;
            let hash = hash
                .as_str()
                .ok_or_else(|| Error::InvalidInput("cas.put returned non-string".into()))?;
            println!("{hash}");
            Ok(())
        }
        Some("get") => {
            let raw = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("cas get needs a hash".into()))?;
            let hash = args::normalize_hash(raw)?;
            let result = client.call("cas.get", json!({ "hash": hash }))?;
            let data = result
                .get("data")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::InvalidInput("cas.get returned no data".into()))?;
            let bytes = b64_decode(data)?;
            if args.get(2).map(String::as_str) == Some("--out") {
                let path = args
                    .get(3)
                    .ok_or_else(|| Error::InvalidInput("cas get --out needs a path".into()))?;
                fs::write(path, bytes)?;
            } else {
                std::io::stdout().write_all(&bytes)?;
            }
            Ok(())
        }
        Some("has") => {
            let raw = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("cas has needs a hash".into()))?;
            let hash = args::normalize_hash(raw)?;
            let has = client.call("cas.has", json!({ "hash": hash }))?;
            println!("{}", has.as_bool().unwrap_or(false));
            Ok(())
        }
        _ => Err(Error::InvalidInput("usage: cas put|get|has ...".into())),
    }
}

fn cap_command(client: &mut Client, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("grant") => {
            let mut kind: Option<String> = None;
            let mut scope: Option<String> = None;
            let mut max: Option<f64> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--kind" => kind = Some(take_value(args, &mut i, "--kind")?),
                    "--scope" => scope = Some(take_value(args, &mut i, "--scope")?),
                    "--max" => {
                        max = Some(parse_value(&take_value(args, &mut i, "--max")?, "--max")?)
                    }
                    other => {
                        return Err(Error::InvalidInput(format!(
                            "unknown cap grant option {other}"
                        )))
                    }
                }
                i += 1;
            }
            let kind = kind.ok_or_else(|| Error::InvalidInput("cap grant needs --kind".into()))?;
            let grant = client.call(
                "cap.grant",
                json!({ "kind": kind, "scope": scope, "max": max }),
            )?;
            print_pretty(&grant)
        }
        Some("list") => print_pretty(&client.call("cap.list", json!({}))?),
        Some("leases") => print_pretty(&client.call("cap.leases", json!({}))?),
        Some("revoke") => {
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("cap revoke needs an id".into()))?;
            print_pretty(&client.call("cap.revoke", json!({ "id": id }))?)
        }
        Some("consume") => {
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("cap consume needs an id".into()))?;
            let mut amount: Option<f64> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--amount" => {
                        amount = Some(parse_value(
                            &take_value(args, &mut i, "--amount")?,
                            "--amount",
                        )?)
                    }
                    other => {
                        return Err(Error::InvalidInput(format!(
                            "unknown cap consume option {other}"
                        )))
                    }
                }
                i += 1;
            }
            let amount =
                amount.ok_or_else(|| Error::InvalidInput("cap consume needs --amount".into()))?;
            print_pretty(&client.call("cap.consume", json!({ "id": id, "amount": amount }))?)
        }
        _ => Err(Error::InvalidInput(
            "usage: cap grant|list|leases|revoke|consume ...".into(),
        )),
    }
}

fn job_command(client: &mut Client, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("add") => job_add(client, &args[1..]),
        Some("list") => print_pretty(&client.call("job.list", json!({}))?),
        Some("show") => {
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("job show needs an id".into()))?;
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

fn model_command(client: &mut Client, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("register") => {
            let path = args.get(1);
            let spec = read_json_input(path)?;
            print_pretty(&client.call("model.register", json!({ "spec": spec }))?)
        }
        Some("list") => print_pretty(&client.call("model.list", json!({}))?),
        Some("pointers") => print_pretty(&client.call("model.pointers", json!({}))?),
        Some("show") => {
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("model show needs an id".into()))?;
            print_pretty(&client.call("model.show", json!({ "id": id }))?)
        }
        Some("stage") => {
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("model stage needs an id".into()))?;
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
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("model promote needs an id".into()))?;
            let reason = reason_option(&args[2..])?;
            print_pretty(&client.call("model.promote", json!({ "id": id, "reason": reason }))?)
        }
        Some("rollback") => {
            let role = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("model rollback needs a role".into()))?;
            let reason = reason_option(&args[2..])?;
            print_pretty(&client.call("model.rollback", json!({ "role": role, "reason": reason }))?)
        }
        Some("demote") => {
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("model demote needs an id".into()))?;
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

fn trace_command(client: &mut Client, args: &[String]) -> Result<()> {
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
                        let limit: u64 = parse_value(&take_value(args, &mut i, "--limit")?, "--limit")?;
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
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("trace show needs an id".into()))?;
            print_pretty(&client.call("trace.show", json!({ "id": id }))?)
        }
        Some("stats") => print_pretty(&client.call("trace.stats", json!({}))?),
        _ => Err(Error::InvalidInput(
            "usage: trace record [FILE|-] | list [--role ROLE] [--verified|--unverified] [--limit N] | show ID | stats".into(),
        )),
    }
}

fn existing_job_ids(client: &mut Client) -> Result<Vec<String>> {
    let jobs = client.call("job.list", json!({}))?;
    Ok(jobs
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|job| {
                    job.get("spec")
                        .and_then(|spec| spec.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default())
}

fn job_add(client: &mut Client, args: &[String]) -> Result<()> {
    let existing = existing_job_ids(client)?;
    let spec = args::parse_job_add(args, &existing)?;
    let job = client.call("job.add", json!({ "job": spec }))?;
    print_pretty(&job)
}

fn job_finish(client: &mut Client, args: &[String]) -> Result<()> {
    let id = args
        .first()
        .ok_or_else(|| Error::InvalidInput("job finish needs an id".into()))?;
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
            "--exit" => exit = Some(parse_value(&take_value(args, &mut i, "--exit")?, "--exit")?),
            "--output-file" => output_file = Some(take_value(args, &mut i, "--output-file")?),
            "--error" => error = Some(take_value(args, &mut i, "--error")?),
            "--now" => now = Some(parse_value(&take_value(args, &mut i, "--now")?, "--now")?),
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
    let id = args
        .first()
        .ok_or_else(|| Error::InvalidInput("job cancel needs an id".into()))?;
    let mut reason: Option<String> = None;
    let mut now: Option<u64> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--reason" => reason = Some(take_value(args, &mut i, "--reason")?),
            "--now" => now = Some(parse_value(&take_value(args, &mut i, "--now")?, "--now")?),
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

fn keygen_command(args: &[String]) -> Result<()> {
    let mut out: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => out = Some(take_value(args, &mut i, "--out")?),
            other => {
                return Err(Error::InvalidInput(format!(
                    "unknown keygen option {other}"
                )))
            }
        }
        i += 1;
    }
    let path = out.unwrap_or_else(|| "identity.key".to_string());
    let identity = Identity::generate()?;
    identity.save_new(Path::new(&path))?;
    print_pretty(&identity.info())
}

fn read_json_input(path: Option<&String>) -> Result<Value> {
    let raw = match path.map(String::as_str) {
        None | Some("-") => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            buf
        }
        Some(path) => fs::read_to_string(path)?,
    };
    Ok(serde_json::from_str(&raw)?)
}

fn manifest_command(dir: &Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("sign") => {
            let input = args.get(1);
            let body = read_json_input(input)?;
            let kernel = Kernel::open(dir)?;
            let envelope = sign_manifest(&body, kernel.identity())?;
            print_pretty(&envelope)
        }
        Some("verify") => {
            let path = args.get(1).ok_or_else(|| {
                Error::InvalidInput("manifest verify needs an envelope file".into())
            })?;
            let mut key: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--key" => key = Some(take_value(args, &mut i, "--key")?),
                    other => {
                        return Err(Error::InvalidInput(format!(
                            "unknown manifest verify option {other}"
                        )))
                    }
                }
                i += 1;
            }
            let envelope = read_json_input(Some(path))?;
            let verified = verify_manifest(&envelope, key.as_deref())?;
            print_pretty(&json!({
                "ok": true,
                "key": verified.key,
                "key_id": verified.key_id,
                "digest": verified.digest
            }))
        }
        _ => Err(Error::InvalidInput(
            "usage: manifest sign [FILE|-] | manifest verify ENVELOPE [--key KEY]".into(),
        )),
    }
}

fn print_pretty<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn print_help() {
    println!(
        "weft - console client for the Weft kernel (OS-2)\n\
         \n\
         usage: weft [--dir DIR] [--workspace DIR] [--socket PATH] <command> ...\n\
         \n\
         (state lives in --dir; $workspace and relative job paths resolve\n\
         against --workspace, which defaults to --dir)\n\
         \n\
         core:\n\
           init                       create or open the state directory\n\
           status                     kernel summary\n\
           identity                   show the state signing identity\n\
           verify                     verify hash chain and event signatures\n\
           log                        print the event log as JSON Lines\n\
           console                    interactive console shell\n\
           keygen [--out FILE]        create an Ed25519 identity.key (0600)\n\
           manifest sign [FILE|-]     sign a JSON manifest envelope\n\
           manifest verify ENVELOPE [--key KEY]\n\
         \n\
         daemon:\n\
           serve --socket PATH        serve JSON Lines over a Unix socket\n\
         \n\
         cas:\n\
           cas put [FILE|-]           store bytes, print sha256:<hex>\n\
           cas get HASH [--out FILE]  read bytes by hash\n\
           cas has HASH               check whether a blob exists\n\
         \n\
         capabilities:\n\
           cap grant --kind KIND [--scope SCOPE] [--max N]\n\
           cap list | cap leases | cap revoke ID | cap consume ID --amount N\n\
         \n\
         jobs:\n\
           job add [options] -- <argv...>\n\
             --id ID --priority N --max-attempts N --backoff-ms N\n\
             --cwd REL --not-before MS --input PATH --timeout-ms N\n\
             --cpu-seconds N --memory-bytes N --file-size-bytes N\n\
             --open-files N --processes N\n\
             --sandbox none|auto|required\n\
             --require KIND[:SCOPE][@MAX]   (repeatable)\n\
           job list | job show ID\n\
           job start [--now MS]       mark the next eligible job running\n\
           job run-next [--now MS]    start and execute under sandbox policy\n\
           job finish ID (--success|--fail) [--exit N] [--output-file FILE]\n\
             [--error TEXT] [--now MS]\n\
           job cancel ID [--reason TEXT] [--now MS]\n\
         \n\
         models (signed registry, one active pointer per role):\n\
           model register [FILE|-]    register a candidate/shadow/canary model card\n\
           model list | model pointers | model show ID\n\
           model stage ID [--status] candidate|shadow|canary\n\
           model promote ID [--reason TEXT]\n\
           model rollback ROLE [--reason TEXT]\n\
           model demote ID [--reason TEXT]\n\
         \n\
         traces:\n\
           trace record [FILE|-]      record signed trace metadata\n\
           trace list [--role ROLE] [--verified|--unverified] [--limit N]\n\
           trace show ID | trace stats\n\
         \n\
         state directory: --dir PATH or WEFT_HOME (default .weft)\n\
         remote client: --socket PATH (or start with `serve --socket PATH`)"
    );
}

// Keep the validate_requests helper reachable for downstream users of the crate.
#[allow(dead_code)]
fn _validate_requests(requests: &[crate::capability::CapabilityRequest]) -> Result<()> {
    ops::validate_requests(requests)
}
