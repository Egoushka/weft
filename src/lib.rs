//! Weft: the small user-space kernel for a work-only computer.
//!
//! OS-1 scope: append-only event log, content-addressed store, scheduler, and
//! capability grants. It is a library first; the `weft` binary is a console
//! client over a state directory.

pub mod capability;
pub mod cas;
pub mod cli;
pub mod error;
pub mod event;
pub mod executor;
pub mod hash;
pub mod kernel;
pub mod scheduler;

pub use error::{Error, Result};
pub use event::Event;
pub use kernel::Kernel;
