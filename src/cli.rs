use crate::capability::{validate_request, CapabilityRequest};
use crate::error::{Error, Result};
use crate::event::now_ms;
use crate::executor::execute_next;
use crate::hash::{is_hash_hex, strip_sha256_prefix};
use crate::kernel::Kernel;
use crate::scheduler::{JobOutcome, JobSpec, StartedJob};
use serde::Serialize;
use serde_json::json;
use std::fs;
use std::io::{Read, Write};

pub fn run(args: Vec<String>) -> Result<()> {
    let (dir, rest) = split_global(args)?;
    if rest.is_empty()
        || matches!(
            rest.first().map(String::as_str),
            Some("help" | "--help" | "-h")
        )
    {
        print_help();
        return Ok(());
    }
    let mut kernel = Kernel::open(&dir)?;
    match rest[0].as_str() {
        "init" => print_pretty(&json!({
            "dir": &dir,
            "events": kernel.events().len(),
            "head": kernel.head()
        })),
        "verify" => print_pretty(&json!({
            "ok": true,
            "events": kernel.verify(),
            "head": kernel.head()
        })),
        "log" => {
            for event in kernel.events() {
                println!("{}", serde_json::to_string(event)?);
            }
            Ok(())
        }
        "cas" => cas_command(&mut kernel, &rest[1..]),
        "cap" => cap_command(&mut kernel, &rest[1..]),
        "job" => job_command(&mut kernel, &rest[1..]),
        "run-next" => run_next(&mut kernel, &rest[1..]),
        other => Err(Error::InvalidInput(format!(
            "unknown command {other}; run `weft help`"
        ))),
    }
}

fn split_global(args: Vec<String>) -> Result<(String, Vec<String>)> {
    let mut dir = std::env::var("WEFT_HOME").unwrap_or_else(|_| ".weft".to_string());
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--dir" {
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| Error::InvalidInput("--dir needs a path".into()))?;
            dir = value.clone();
        } else if let Some(value) = arg.strip_prefix("--dir=") {
            if value.is_empty() {
                return Err(Error::InvalidInput("--dir needs a path".into()));
            }
            dir = value.to_string();
        } else {
            rest.push(arg.clone());
        }
        i += 1;
    }
    Ok((dir, rest))
}

fn cas_command(kernel: &mut Kernel, args: &[String]) -> Result<()> {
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
            let hash = kernel.cas().put(&bytes)?;
            println!("sha256:{hash}");
            Ok(())
        }
        Some("get") => {
            let raw = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("cas get needs a hash".into()))?;
            let hash = normalize_hash(raw)?;
            let bytes = kernel.cas().get(&hash)?;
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
            let hash = normalize_hash(raw)?;
            println!("{}", kernel.cas().has(&hash));
            Ok(())
        }
        _ => Err(Error::InvalidInput("usage: cas put|get|has ...".into())),
    }
}

fn cap_command(kernel: &mut Kernel, args: &[String]) -> Result<()> {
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
            let grant = kernel.grant(&kind, scope, max)?;
            print_pretty(&grant)
        }
        Some("list") => print_pretty(&kernel.grants()),
        Some("revoke") => {
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("cap revoke needs an id".into()))?;
            let grant = kernel.revoke_grant(id)?;
            print_pretty(&grant)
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
            let grant = kernel.consume(id, amount)?;
            print_pretty(&grant)
        }
        _ => Err(Error::InvalidInput(
            "usage: cap grant|list|revoke|consume ...".into(),
        )),
    }
}

fn job_command(kernel: &mut Kernel, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("add") => job_add(kernel, &args[1..]),
        Some("list") => print_pretty(&kernel.jobs()),
        Some("show") => {
            let id = args
                .get(1)
                .ok_or_else(|| Error::InvalidInput("job show needs an id".into()))?;
            let job = kernel
                .job(id)
                .cloned()
                .ok_or_else(|| Error::UnknownJob(id.clone()))?;
            let missing = kernel.missing_requirements(&job.spec.requires);
            print_pretty(&json!({ "job": job, "missing_requirements": missing }))
        }
        Some("start") => {
            let now = now_from_args(&args[1..])?;
            let started: Option<StartedJob> = kernel.start_next(now)?;
            print_pretty(&started)
        }
        Some("run-next") => run_next(kernel, &args[1..]),
        Some("finish") => job_finish(kernel, &args[1..]),
        Some("cancel") => job_cancel(kernel, &args[1..]),
        _ => Err(Error::InvalidInput(
            "usage: job add|list|show|start|run-next|finish|cancel ...".into(),
        )),
    }
}

fn job_add(kernel: &mut Kernel, args: &[String]) -> Result<()> {
    let pos = args
        .iter()
        .position(|arg| arg == "--")
        .ok_or_else(|| Error::InvalidInput("job add needs -- <command...>".into()))?;
    let (opts, tail) = args.split_at(pos);
    let command = &tail[1..];
    if command.is_empty() {
        return Err(Error::InvalidInput(
            "job add needs a command after --".into(),
        ));
    }
    let mut id: Option<String> = None;
    let mut priority = 0i32;
    let mut max_attempts = 1u32;
    let mut retry_backoff_ms = 0u64;
    let mut cwd: Option<String> = None;
    let mut not_before_ms: Option<u64> = None;
    let mut requires: Vec<CapabilityRequest> = Vec::new();
    let mut inputs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < opts.len() {
        match opts[i].as_str() {
            "--id" => id = Some(take_value(opts, &mut i, "--id")?),
            "--priority" => {
                priority = parse_value(&take_value(opts, &mut i, "--priority")?, "--priority")?
            }
            "--max-attempts" => {
                max_attempts = parse_value(
                    &take_value(opts, &mut i, "--max-attempts")?,
                    "--max-attempts",
                )?
            }
            "--backoff-ms" => {
                retry_backoff_ms =
                    parse_value(&take_value(opts, &mut i, "--backoff-ms")?, "--backoff-ms")?
            }
            "--cwd" => cwd = Some(take_value(opts, &mut i, "--cwd")?),
            "--not-before" => {
                not_before_ms = Some(parse_value(
                    &take_value(opts, &mut i, "--not-before")?,
                    "--not-before",
                )?)
            }
            "--require" => requires.push(parse_require(&take_value(opts, &mut i, "--require")?)?),
            "--input" => inputs.push(take_value(opts, &mut i, "--input")?),
            other => {
                return Err(Error::InvalidInput(format!(
                    "unknown job add option {other}"
                )))
            }
        }
        i += 1;
    }
    let id = match id {
        Some(id) => id,
        None => next_job_id(kernel),
    };
    let spec = JobSpec {
        id,
        command: command.to_vec(),
        cwd,
        requires,
        priority,
        max_attempts,
        retry_backoff_ms,
        not_before_ms,
        inputs,
    };
    let job = kernel.enqueue(spec)?;
    print_pretty(&job)
}

fn job_finish(kernel: &mut Kernel, args: &[String]) -> Result<()> {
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
        Some(path) => Some(format!("sha256:{}", kernel.cas().put(&fs::read(path)?)?)),
        None => None,
    };
    let job = kernel.finish(
        id,
        JobOutcome {
            success,
            exit_code: exit,
            output,
            error,
        },
        now.unwrap_or_else(now_ms),
    )?;
    print_pretty(&job)
}

fn job_cancel(kernel: &mut Kernel, args: &[String]) -> Result<()> {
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
    let job = kernel.cancel(id, reason, now.unwrap_or_else(now_ms))?;
    print_pretty(&job)
}

fn run_next(kernel: &mut Kernel, args: &[String]) -> Result<()> {
    let now = now_from_args(args)?;
    let report = execute_next(kernel, now)?;
    print_pretty(&report)
}

fn now_from_args(args: &[String]) -> Result<u64> {
    let mut now = now_ms();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--now" {
            now = parse_value(&take_value(args, &mut i, "--now")?, "--now")?;
        } else {
            return Err(Error::InvalidInput(format!("unknown option {}", args[i])));
        }
        i += 1;
    }
    Ok(now)
}

fn parse_require(text: &str) -> Result<CapabilityRequest> {
    let (base, max) = match text.rsplit_once('@') {
        Some((base, max)) => (base, Some(parse_value::<f64>(max, "--require max")?)),
        None => (text, None),
    };
    let (kind, scope) = match base.split_once(':') {
        Some((kind, scope)) => (kind, Some(scope.to_string())),
        None => (base, None),
    };
    let request = CapabilityRequest {
        kind: kind.to_string(),
        scope,
        max,
    };
    validate_request(&request)?;
    Ok(request)
}

fn next_job_id(kernel: &Kernel) -> String {
    let mut n = kernel.jobs().len() + 1;
    loop {
        let candidate = format!("job-{n}");
        if kernel.job(&candidate).is_none() {
            return candidate;
        }
        n += 1;
    }
}

fn take_value(args: &[String], i: &mut usize, flag: &str) -> Result<String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| Error::InvalidInput(format!("{flag} needs a value")))
}

fn parse_value<T>(text: &str, flag: &str) -> Result<T>
where
    T: std::str::FromStr,
{
    text.parse::<T>()
        .map_err(|_| Error::InvalidInput(format!("invalid {flag}: {text}")))
}

fn normalize_hash(value: &str) -> Result<String> {
    let hash = strip_sha256_prefix(value.trim());
    if !is_hash_hex(hash) {
        return Err(Error::InvalidInput(format!("not a sha256 hash: {value}")));
    }
    Ok(hash.to_string())
}

fn print_pretty<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn print_help() {
    println!(
        "weft - console client for the Weft kernel (OS-1)\n\
         \n\
         usage: weft [--dir DIR] <command> ...\n\
         \n\
         core:\n\
           init                       create or open the state directory\n\
           verify                     verify the event-log hash chain\n\
           log                        print the event log as JSON Lines\n\
         \n\
         cas:\n\
           cas put [FILE|-]           store bytes, print sha256:<hex>\n\
           cas get HASH [--out FILE]  read bytes by hash\n\
           cas has HASH               check whether a blob exists\n\
         \n\
         capabilities:\n\
           cap grant --kind KIND [--scope SCOPE] [--max N]\n\
           cap list | cap revoke ID | cap consume ID --amount N\n\
         \n\
         jobs:\n\
           job add [options] -- <argv...>\n\
             --id ID --priority N --max-attempts N --backoff-ms N\n\
             --cwd REL --not-before MS --input PATH\n\
             --require KIND[:SCOPE][@MAX]   (repeatable)\n\
           job list | job show ID\n\
           job start [--now MS]       mark the next eligible job running\n\
           job run-next [--now MS]    start and execute the next eligible job\n\
           job finish ID (--success|--fail) [--exit N] [--output-file FILE]\n\
             [--error TEXT] [--now MS]\n\
           job cancel ID [--reason TEXT] [--now MS]\n\
         \n\
         state directory: --dir PATH or WEFT_HOME (default .weft)"
    );
}
