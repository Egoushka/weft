//! `keygen` and `manifest`: the commands that never reach a kernel client.

use super::shared::{needs, print_pretty, read_json_input};
use crate::args::take_value;
use crate::error::{Error, Result};
use crate::sign::{sign_manifest, verify_manifest, Identity};
use crate::Kernel;
use serde_json::json;
use std::path::Path;

pub(super) fn keygen_command(args: &[String]) -> Result<()> {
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

pub(super) fn manifest_command(dir: &Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("sign") => {
            let input = args.get(1);
            let body = read_json_input(input)?;
            let kernel = Kernel::open(dir)?;
            let envelope = sign_manifest(&body, kernel.identity())?;
            print_pretty(&envelope)
        }
        Some("verify") => {
            let path = needs(args, 1, "manifest verify needs an envelope file")?;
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
