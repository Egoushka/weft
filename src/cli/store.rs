//! `cas` and `cap`: blobs and capability grants.

use super::shared::{needs, print_pretty};
use crate::args::{self, take_parsed, take_value};
use crate::client::Client;
use crate::codec::{b64_decode, b64_encode};
use crate::error::{Error, Result};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};

pub(super) fn cas_command(client: &mut Client, args: &[String]) -> Result<()> {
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
            let raw = needs(args, 1, "cas get needs a hash")?;
            let hash = args::normalize_hash(raw)?;
            let result = client.call("cas.get", json!({ "hash": hash }))?;
            let data = result
                .get("data")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::InvalidInput("cas.get returned no data".into()))?;
            let bytes = b64_decode(data)?;
            if args.get(2).map(String::as_str) == Some("--out") {
                let path = needs(args, 3, "cas get --out needs a path")?;
                fs::write(path, bytes)?;
            } else {
                std::io::stdout().write_all(&bytes)?;
            }
            Ok(())
        }
        Some("has") => {
            let raw = needs(args, 1, "cas has needs a hash")?;
            let hash = args::normalize_hash(raw)?;
            let has = client.call("cas.has", json!({ "hash": hash }))?;
            println!("{}", has.as_bool().unwrap_or(false));
            Ok(())
        }
        _ => Err(Error::InvalidInput("usage: cas put|get|has ...".into())),
    }
}

pub(super) fn cap_command(client: &mut Client, args: &[String]) -> Result<()> {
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
                    "--max" => max = Some(take_parsed(args, &mut i, "--max")?),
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
            let id = needs(args, 1, "cap revoke needs an id")?;
            print_pretty(&client.call("cap.revoke", json!({ "id": id }))?)
        }
        Some("consume") => {
            let id = needs(args, 1, "cap consume needs an id")?;
            let mut amount: Option<f64> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--amount" => amount = Some(take_parsed(args, &mut i, "--amount")?),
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
