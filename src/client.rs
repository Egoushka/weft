//! A client is either an in-process kernel or a socket connection to a
//! running `weft serve` daemon. Both speak the same JSON operation vocabulary.

use crate::error::Result;
use crate::kernel::Kernel;
use crate::ops;
use crate::protocol;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub enum Client {
    Local(Box<Kernel>),
    Remote(PathBuf),
}

impl Client {
    pub fn open(dir: &Path, socket: Option<&Path>) -> Result<Self> {
        Self::open_with_workspace(dir, None, socket)
    }

    pub fn open_with_workspace(
        dir: &Path,
        workspace: Option<&Path>,
        socket: Option<&Path>,
    ) -> Result<Self> {
        match socket {
            Some(path) => Ok(Client::Remote(path.to_path_buf())),
            None => Ok(Client::Local(Box::new(match workspace {
                Some(workspace) => Kernel::open_with_workspace(dir, workspace)?,
                None => Kernel::open(dir)?,
            }))),
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Client::Remote(_))
    }

    pub fn call(&mut self, op: &str, params: Value) -> Result<Value> {
        match self {
            Client::Local(kernel) => ops::dispatch(kernel, op, params),
            Client::Remote(path) => protocol::call_value(path, op, params),
        }
    }
}
