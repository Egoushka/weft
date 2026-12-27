//! What several command groups need.

use crate::error::{Error, Result};
use serde_json::Value;
use std::fs;
use std::io::Read;

/// The argument at `index`, or the usage error `message`.
pub(super) fn needs<'a>(args: &'a [String], index: usize, message: &str) -> Result<&'a String> {
    args.get(index)
        .ok_or_else(|| Error::InvalidInput(message.into()))
}

pub(super) fn read_json_input(path: Option<&String>) -> Result<Value> {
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

pub(super) fn print_pretty<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
