//! rda: IDA Pro 9.5 from the command line.
//!
//! The binary talks to IDA through ida-nexus (one IDA process per database,
//! shared with the GUI and other clients) over HTTP on 127.0.0.1, and runs
//! its own Python package inside IDA (`python/rda`, embedded and installed
//! by content hash). This crate is the client: CLI, transport, query
//! planner, filter engine, rendering. Linux only.

#[cfg(not(target_os = "linux"))]
compile_error!("rda supports Linux only");

pub mod app;
pub mod background;
pub mod binexport;
pub mod cli;
pub mod cmds;
pub mod config;
pub mod dsc;
pub mod error;
pub mod fat;
pub mod filter;
pub mod git;
pub mod hex;
pub mod idacheck;
pub mod interrupt;
pub mod kc;
pub mod kcdiff;
pub mod nexus;
pub mod pkg;
pub mod plan;
pub mod render;
pub mod room;
pub mod session;
pub mod store;
pub mod textdiff;
pub mod worker;
pub mod workspace;

pub use error::{Error, Result};
