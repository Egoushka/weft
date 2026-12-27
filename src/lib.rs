//! Weft: the small user-space kernel for a work-only computer.
//!
//! OS-2 scope: signed append-only event log, content-addressed store, scheduler,
//! capability grants with budget leases, OS sandbox adapter, and a Unix-socket
//! daemon/console shell. It is a library first; the `weft` binary is a console
//! client over a state directory or a running daemon.

pub mod args;
pub mod capability;
pub mod cas;
pub mod cli;
pub mod client;
pub mod codec;
pub mod console;
pub mod error;
pub mod event;
pub mod executor;
pub mod hash;
pub mod kernel;
pub mod models;
pub mod ops;
pub mod protocol;
pub mod sandbox;
mod sandbox_mode;
pub mod scheduler;
pub mod secrets;
pub mod server;
pub mod sign;

pub use error::{Error, Result};
pub use event::Event;
pub use kernel::Kernel;
