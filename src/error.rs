//! Error types: `Error` (thiserror), whose variants map to exit codes.

use std::fmt;

/// Process exit codes.
pub mod exitcode {
    pub const OK: i32 = 0;
    pub const RUNTIME: i32 = 1;
    pub const USAGE: i32 = 2;
    /// The IDA process or the transport to it.
    pub const IDA: i32 = 3;
    /// IDA or ida-nexus not installed.
    pub const NO_IDA: i32 = 4;
    /// Interrupted (Ctrl-C).
    pub const INTERRUPTED: i32 = 130;
}

/// An error the in-IDA package reported: a stable code, the message, and
/// what to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub code: String,
    pub msg: String,
    pub hint: Option<String>,
    /// The address the error is about (`not_mapped`: the CLI looks for the
    /// workspace database that has it).
    pub address: Option<String>,
}

impl fmt::Display for Remote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)?;
        if let Some(h) = &self.hint {
            write!(f, " ({})", h.replace('\n', "; "))?;
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The package's answer: the code picks the exit status.
    #[error("{0}")]
    Remote(Remote),

    #[error("bad filter expression: {0}")]
    FilterParse(String),

    #[error("invalid filter: {0}")]
    FilterInvalid(String),

    /// An option or argument that cannot apply (exit status 2).
    #[error("{0}")]
    Usage(String),

    #[error(
        "unknown output format '{0}' (expected: table, compact, json, jsonl, csv, tsv, ids, tree, c, asm)"
    )]
    Format(String),

    #[error("config: {0}")]
    Config(String),

    /// ida-nexus or IDA itself is missing.
    #[error("{0}")]
    NoIda(String),

    /// The IDA process: spawn, transport, protocol.
    #[error("{0}")]
    Ida(String),

    /// The IDA process is busy with another command, or stuck: what it
    /// runs, and what to do (exit status 3).
    #[error("{msg}")]
    Busy { msg: String, tips: Vec<String> },

    /// The IDA process is on its way out: ida-nexus answers nothing while
    /// IDA saves and closes the database (`session::wait_exit`).
    #[error("the IDA process is closing the database: run the command again once it has")]
    Leaving,

    /// An IDA process that did nothing as it started, and was stopped.
    #[error("{0}")]
    NotReady(String),

    #[error("interrupted")]
    Interrupted,

    /// A list out of its time: the rows it has, and why they aren't all.
    #[error("{why}")]
    Cut { rows: String, why: Box<Error> },

    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Process exit code for this error.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::FilterParse(_)
            | Error::FilterInvalid(_)
            | Error::Usage(_)
            | Error::Format(_) => exitcode::USAGE,
            Error::Remote(r) if r.code == "bad_args" => exitcode::USAGE,
            Error::Remote(r) if r.code == "cancelled" => exitcode::INTERRUPTED,
            Error::NoIda(_) => exitcode::NO_IDA,
            Error::Ida(_) | Error::Busy { .. } | Error::Leaving | Error::NotReady(_) => {
                exitcode::IDA
            }
            Error::Interrupted => exitcode::INTERRUPTED,
            Error::Cut { why, .. } => why.exit_code(),
            _ => exitcode::RUNTIME,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
