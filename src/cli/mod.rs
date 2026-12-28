//! CLI definition (clap derive). Global flags work after any subcommand.
//! Parse through `parse`/`try_parse_from`: `command()` adds the grouped
//! top-level help, the examples under some commands, and the one-line
//! global-options footer of every subcommand's help.
//!
//! `commands` holds every command, `code`, `data` and `annotate` most of
//! their arguments, `help` the help's colors, groups, examples and layout,
//! `parse` the argv clap misreads and the tips under an error.

mod annotate;
mod code;
mod commands;
mod data;
mod help;
mod parse;

use clap::{Args, Parser};

pub use annotate::*;
pub use code::*;
pub use commands::*;
pub use data::*;
pub use help::{STYLES, command};
#[cfg(test)]
pub(crate) use parse::argv;
pub use parse::{parse, try_parse_from};

#[derive(Parser, Debug)]
#[command(
    name = "rda",
    version,
    about = "IDA from the command line",
    styles = STYLES,
    arg_required_else_help = true,
    // `rda help` is ours: topics and per-command help.
    disable_help_subcommand = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    /// The database: an alias, a binary (no `rda open` needed) or an .i64 [default: the workspace's]
    #[arg(short = 'd', long, global = true, value_name = "DB", hide = true)]
    pub db: Option<String>,

    /// Output format: table, compact, json, jsonl, csv, tsv, ids, tree, c, asm
    #[arg(short = 'o', long, global = true, value_name = "FORMAT", hide = true,
          value_parser = crate::render::Format::parse)]
    pub format: Option<crate::render::Format>,

    /// Print JSON, as -o json
    #[arg(long, global = true, hide = true)]
    pub json: bool,

    /// Print no notes on stderr; a cut list still says so
    #[arg(short, long, global = true, hide = true)]
    pub quiet: bool,

    /// Print timings on stderr, and notes in full (the database -d found elsewhere, each function find c missed)
    #[arg(short, long, action = clap::ArgAction::Count, global = true, hide = true)]
    pub verbose: u8,

    /// Seconds IDA may spend on the command [default: 100]
    #[arg(long, global = true, value_name = "SECS", hide = true)]
    pub timeout: Option<u64>,
}

/// List options, shared by every command that prints rows.
#[derive(Args, Debug, Clone, Default)]
#[command(next_help_heading = "List options")]
pub struct QueryOpts {
    /// Keep rows matching EXPR: 'size > 100 AND name ~ init' (rda help filter); -f again ANDs
    #[arg(short = 'f', long, value_name = "EXPR")]
    pub filter: Vec<String>,
    /// Columns to keep, in order; -a,b drops instead
    #[arg(long, value_name = "A,B", allow_hyphen_values = true)]
    pub fields: Option<String>,
    /// Sort by fields; -field descends
    #[arg(long, value_name = "A,-B", allow_hyphen_values = true)]
    pub sort: Option<String>,
    /// At most N rows, 0 for all [default: 100 on a terminal, all in a pipe]
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
    /// Print the row count
    #[arg(long)]
    pub count: bool,
}

/// `--limit` where rows aren't capped: their number is what was asked for
/// (a function's instructions, the addresses given, one function's
/// accesses, a byte range's differences).
fn uncapped(a: clap::Arg) -> clap::Arg {
    a.help("At most N rows [default: all]")
}

impl QueryOpts {
    /// The list options given, as typed: for output that isn't rows (the C,
    /// a hexdump) they would do nothing.
    #[must_use]
    pub fn given(&self) -> Vec<&'static str> {
        [
            (!self.filter.is_empty(), "-f"),
            (self.fields.is_some(), "--fields"),
            (self.sort.is_some(), "--sort"),
            (self.limit.is_some(), "--limit"),
            (self.count, "--count"),
        ]
        .into_iter()
        .filter_map(|(on, flag)| on.then_some(flag))
        .collect()
    }

    /// `-f A -f B` as one filter: `(A) AND (B)`.
    #[must_use]
    pub fn filter(&self) -> Option<String> {
        match self.filter.as_slice() {
            [] => None,
            [f] => Some(f.clone()),
            fs => Some(
                fs.iter()
                    .map(|f| format!("({f})"))
                    .collect::<Vec<_>>()
                    .join(" AND "),
            ),
        }
    }

    pub fn to_plan(&self, pattern: Option<&str>) -> crate::plan::QueryArgs {
        crate::plan::QueryArgs {
            filter: self.filter(),
            pattern: pattern.map(str::to_string),
            fields: self.fields.clone(),
            sort: self.sort.clone(),
            limit: self.limit,
            offset: None, // `cmds::List::pages` sets it
            count: self.count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_add_up() {
        // -f again: both
        let c = try_parse_from(argv("fn ls -f 'size > 10' -f 'name ~ x'")).unwrap();
        let Commands::Fn(FnCmd::Ls { q, .. }) = c.command else {
            panic!("not fn ls");
        };
        assert_eq!(q.filter().as_deref(), Some("(size > 10) AND (name ~ x)"));
        let f = rda_common::filter::Filter::parse(&q.filter().unwrap()).unwrap();
        let row = |size: u64, name: &str| serde_json::json!({"size": size, "name": name});
        assert!(f.keeps(&row(20, "fox")).unwrap() && !f.keeps(&row(20, "dog")).unwrap());
    }
}
