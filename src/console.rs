//! Console-first shell over a local kernel or a socket daemon.

use crate::args as argp;
use crate::client::Client;
use crate::error::Result;
use crate::hash::{is_hash_hex, strip_sha256_prefix};
use serde_json::{json, Value};
use std::io::{BufRead, IsTerminal, Write};

pub fn run(mut client: Client) -> Result<()> {
    let stdin = std::io::stdin();
    let interactive = stdin.is_terminal();
    let mut input = stdin.lock();
    let mut output = std::io::stdout().lock();
    run_io(&mut client, &mut input, &mut output, interactive)
}

/// Testable console loop: reads commands from `input`, writes results to
/// `output`. Prompts are printed only when `interactive` is true.
pub fn run_io<R: BufRead, W: Write>(
    client: &mut Client,
    input: &mut R,
    output: &mut W,
    interactive: bool,
) -> Result<()> {
    if interactive {
        writeln!(output, "Weft console. Type `help` for commands.")?;
    }
    let mut line = String::new();
    loop {
        if interactive {
            write!(output, "weft> ")?;
            output.flush()?;
        }
        line.clear();
        if input.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens = match argp::shell_split(trimmed) {
            Ok(tokens) => tokens,
            Err(error) => {
                writeln!(output, "error: {error}")?;
                continue;
            }
        };
        if tokens.is_empty() {
            continue;
        }
        let command = tokens[0].as_str();
        let rest = &tokens[1..];
        match command {
            "quit" | "exit" => break,
            "help" | "?" => writeln!(output, "{}", help_text())?,
            "status" => call_and_print(client, output, "status", json!({})),
            "identity" => call_and_print(client, output, "identity", json!({})),
            "verify" => call_and_print(client, output, "verify", json!({})),
            "log" => call_and_print(client, output, "log", json!({})),
            "jobs" => call_and_print(client, output, "job.list", json!({})),
            "caps" => call_and_print(client, output, "cap.list", json!({})),
            "leases" => call_and_print(client, output, "cap.leases", json!({})),
            "grant" => console_grant(client, output, rest),
            "add" => console_add(client, output, rest),
            "show" => console_show(client, output, rest),
            "cancel" => console_cancel(client, output, rest),
            "run-next" => console_run_next(client, output, rest),
            "cas-put" => console_cas_put(client, output, rest),
            "cas-get" => console_cas_get(client, output, rest),
            other => {
                writeln!(output, "error: unknown command `{other}`; type `help`")?;
            }
        }
    }
    Ok(())
}

fn call_and_print<W: Write>(client: &mut Client, output: &mut W, op: &str, params: Value) {
    match client.call(op, params) {
        Ok(value) => {
            if let Ok(text) = serde_json::to_string_pretty(&value) {
                let _ = writeln!(output, "{text}");
            }
        }
        Err(error) => {
            let _ = writeln!(output, "error: {error}");
        }
    }
}

fn console_grant<W: Write>(client: &mut Client, output: &mut W, args: &[String]) {
    let mut kind: Option<String> = None;
    let mut scope: Option<String> = None;
    let mut max: Option<f64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--kind" => kind = argp::flag_value(args, &mut i, "--kind").ok(),
            "--scope" => scope = argp::flag_value(args, &mut i, "--scope").ok(),
            "--max" => {
                max = argp::flag_value(args, &mut i, "--max")
                    .ok()
                    .and_then(|value| value.parse::<f64>().ok())
            }
            other => {
                let _ = writeln!(output, "error: unknown grant option {other}");
                return;
            }
        }
        i += 1;
    }
    let Some(kind) = kind else {
        let _ = writeln!(output, "error: grant needs --kind KIND");
        return;
    };
    call_and_print(
        client,
        output,
        "cap.grant",
        json!({ "kind": kind, "scope": scope, "max": max }),
    );
}

fn console_add<W: Write>(client: &mut Client, output: &mut W, args: &[String]) {
    let jobs = match client.call("job.list", json!({})) {
        Ok(value) => value,
        Err(error) => {
            let _ = writeln!(output, "error: {error}");
            return;
        }
    };
    let existing = existing_ids(&jobs);
    let spec = match argp::parse_job_add(args, &existing) {
        Ok(spec) => spec,
        Err(error) => {
            let _ = writeln!(output, "error: {error}");
            return;
        }
    };
    call_and_print(client, output, "job.add", json!({ "job": spec }));
}

fn console_show<W: Write>(client: &mut Client, output: &mut W, args: &[String]) {
    let Some(id) = args.first() else {
        let _ = writeln!(output, "error: show needs a job id");
        return;
    };
    call_and_print(client, output, "job.show", json!({ "id": id }));
}

fn console_cancel<W: Write>(client: &mut Client, output: &mut W, args: &[String]) {
    let Some(id) = args.first() else {
        let _ = writeln!(output, "error: cancel needs a job id");
        return;
    };
    let mut reason: Option<String> = None;
    let mut now: Option<u64> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--reason" => reason = argp::flag_value(args, &mut i, "--reason").ok(),
            "--now" => {
                now = argp::flag_value(args, &mut i, "--now")
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
            }
            other => {
                let _ = writeln!(output, "error: unknown cancel option {other}");
                return;
            }
        }
        i += 1;
    }
    call_and_print(
        client,
        output,
        "job.cancel",
        json!({ "id": id, "reason": reason, "now": now }),
    );
}

fn console_run_next<W: Write>(client: &mut Client, output: &mut W, args: &[String]) {
    let mut now: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--now" {
            now = argp::flag_value(args, &mut i, "--now")
                .ok()
                .and_then(|value| value.parse::<u64>().ok());
        } else {
            let _ = writeln!(output, "error: unknown run-next option {}", args[i]);
            return;
        }
        i += 1;
    }
    call_and_print(client, output, "run.next", json!({ "now": now }));
}

fn console_cas_put<W: Write>(client: &mut Client, output: &mut W, args: &[String]) {
    let Some(data) = args.first() else {
        let _ = writeln!(output, "error: cas-put needs base64 data");
        return;
    };
    call_and_print(client, output, "cas.put", json!({ "data": data }));
}

fn console_cas_get<W: Write>(client: &mut Client, output: &mut W, args: &[String]) {
    let Some(hash) = args.first() else {
        let _ = writeln!(output, "error: cas-get needs a hash");
        return;
    };
    let normalized = strip_sha256_prefix(hash.trim());
    if !is_hash_hex(normalized) {
        let _ = writeln!(output, "error: not a sha256 hash: {hash}");
        return;
    }
    call_and_print(client, output, "cas.get", json!({ "hash": normalized }));
}

fn existing_ids(jobs: &Value) -> Vec<String> {
    jobs.as_array()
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
        .unwrap_or_default()
}

pub fn help_text() -> &'static str {
    "console commands:\n\
     \x20 status                 kernel summary\n\
     \x20 identity               show signing identity\n\
     \x20 verify                 re-check hash chain and signatures\n\
     \x20 log                    print the event log\n\
     \x20 jobs                   list jobs\n\
     \x20 show ID                show one job\n\
     \x20 caps                   list capability grants\n\
     \x20 leases                 list active budget leases\n\
     \x20 grant --kind KIND [--scope S] [--max N]\n\
     \x20 add [job options] -- <argv...>\n\
     \x20 cancel ID [--reason TEXT] [--now MS]\n\
     \x20 run-next [--now MS]    execute the next eligible job\n\
     \x20 cas-put BASE64 | cas-get HASH\n\
     \x20 quit"
}
