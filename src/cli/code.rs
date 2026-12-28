//! The commands that read code: dis, dec, fn, xref, cg, class.

use clap::{Args, Subcommand};
use std::path::PathBuf;

use super::{QueryOpts, uncapped};

#[derive(Args, Debug)]
pub struct DisArgs {
    /// An address, a function (its name or entry: all of it), or 0x1000..0x1040: as --end says
    #[arg(value_name = "ADDR")]
    pub target: String,
    /// Instructions [default: 20; a function: all of it]
    #[arg(short = 'n', value_name = "N", conflicts_with_all = ["end", "context"])]
    pub num: Option<usize>,
    /// Up to this address, inclusive
    #[arg(long, value_name = "ADDR", conflicts_with = "context")]
    pub end: Option<String>,
    /// N instructions on each side of ADDR, > marking it; a function: N before, all of it, N after
    #[arg(short = 'C', long = "context", value_name = "N")]
    pub context: Option<usize>,
    #[command(flatten)]
    pub q: QueryOpts,
}

#[derive(Args, Debug)]
pub struct DecArgs {
    /// Functions (rda help targets; - reads them from stdin, a line each) [default with --at: the one holding ADDR]
    #[arg(value_name = "FUNC", required_unless_present = "at")]
    pub targets: Vec<String>,
    /// Only lines A to B, numbered (1-based, inclusive; A: to the end)
    #[arg(long, value_name = "A:B")]
    pub lines: Option<String>,
    /// Only lines matching RE, numbered, any case (a folded line: its own lines too); with --lines, those of A to B
    #[arg(long, value_name = "RE")]
    pub grep: Option<String>,
    /// The statement holding ADDR, marked >, and the lines around it, numbered
    #[arg(long, value_name = "ADDR", conflicts_with_all = ["lines", "grep"])]
    pub at: Option<String>,
    /// A switch's case N (0x40, 64, an enum member, default), numbered: its lines to the next case, then the labels its gotos go to
    #[arg(long = "case", value_name = "N", allow_negative_numbers = true, conflicts_with_all = ["lines", "grep", "at"])]
    pub case: Option<String>,
    /// Lines around --grep's matches or --at's line [default: 0; --at: 3]
    #[arg(short = 'C', long = "context", value_name = "N")]
    pub context: Option<usize>,
    /// Each line's address in front of it
    #[arg(long)]
    pub addr: bool,
    /// Without the local variables' declarations (one line per type by default; `rda lvar ls F` lists them)
    #[arg(long)]
    pub no_locals: bool,
    /// Every line as Hex-Rays prints it: each local's declaration and register, the workspace's fold rules and Go's left unapplied (rda help workspace)
    #[arg(long)]
    pub raw: bool,
    /// Write the C to FILE instead of stdout; to DIR/, one FILE per function
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// With IDA's gooMBA: mixed boolean-arithmetic made plain, each rewrite proved by z3 (a sign test may read as a bit test); decompiled anew, not kept
    #[arg(long)]
    pub mba: bool,
}

#[derive(Args, Debug)]
pub struct FnMemArgs {
    /// Functions (rda help targets; - reads them from stdin, a line each)
    #[arg(required = true, value_name = "FUNC")]
    pub targets: Vec<String>,
    /// The functions it calls too, N calls deep, each's rows at its call, in the C's order
    #[arg(long, value_name = "N")]
    pub depth: Option<u32>,
    /// Each call of ACCESSOR as a row, with its arguments (not followed; repeatable)
    #[arg(long, value_name = "ACCESSOR")]
    pub via: Vec<String>,
    /// From the C that dec --mba prints
    #[arg(long, conflicts_with_all = ["depth", "via"])]
    pub mba: bool,
    #[command(flatten)]
    pub q: QueryOpts,
}

#[derive(Subcommand, Debug)]
pub enum FnCmd {
    /// List functions
    Ls {
        /// Part of the name, any case (* is any text), or a regular expression written as one ('a|b', '^X')
        #[arg(value_name = "PATTERN")]
        pattern: Option<String>,
        /// From this address
        #[arg(long, value_name = "ADDR")]
        start: Option<String>,
        /// Up to this address
        #[arg(long, value_name = "ADDR")]
        end: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Show one function: bounds, chunks, prototype, references
    Get {
        /// A function (rda help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        /// Fields to keep, in order; -a,b drops instead
        #[arg(long, value_name = "A,B", allow_hyphen_values = true)]
        fields: Option<String>,
    },
    /// List a function's loads and stores, from its C, system registers' too
    #[command(mut_arg("limit", uncapped))]
    Mem(FnMemArgs),
    /// List code no function holds: what analysis may have missed
    Gaps {
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Make functions at ADDR…, one undo point
    Create {
        /// Their entry points; - reads them from stdin (each line's first word)
        #[arg(value_name = "ADDR", required = true)]
        targets: Vec<String>,
        /// One function's last address [default: IDA finds the end]
        #[arg(long, value_name = "ADDR")]
        end: Option<String>,
    },
    /// Delete a function (its code stays)
    Rm {
        /// A function: its name, or its start
        #[arg(value_name = "FUNC")]
        target: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum XrefCmd {
    /// List references to ADDR: calls (virtual too), jumps, data
    To {
        /// An address, a name, a method (Class::method), a vtable slot (Class::vtable+0x10), or memory as dec prints it ('*(g + 8)', 'g[0x2D*$k + 0x50]', '*($p + 0x280)')
        #[arg(value_name = "ADDR")]
        target: String,
        /// Computed accesses at any index, from every function, and what an ELF's headers and symbol table or a Go program's tables refer to
        #[arg(long)]
        all: bool,
        /// The references in database OTHER: another image's calls of it, by address, by name, and virtual ones by PAC discriminator
        #[arg(long = "in", value_name = "OTHER", conflicts_with = "all")]
        r#in: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List references from ADDR, or from all of a function
    From {
        /// An instruction's address, or a function (its name or entry)
        #[arg(value_name = "ADDR")]
        target: String,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum CgCmd {
    /// Show the functions calling FUNC, with the call sites
    Callers {
        /// A function, a method (Class::method) or an Objective-C selector (save:)
        #[arg(value_name = "FUNC")]
        target: String,
        /// Levels [default: 1]
        #[arg(long, value_name = "N")]
        depth: Option<usize>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Show the functions FUNC calls, with the call sites
    Callees {
        /// A function, or a method (Class::method)
        #[arg(value_name = "FUNC")]
        target: String,
        /// Levels [default: 1]
        #[arg(long, value_name = "N")]
        depth: Option<usize>,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum ClassCmd {
    /// List C++ classes
    Ls {
        /// Part of the name, any case (* is any text), or a regular expression written as one ('a|b', '^X')
        #[arg(value_name = "PATTERN")]
        pattern: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Show a class: bases, size, vtable, derived classes
    Get {
        /// A class name
        #[arg(value_name = "CLASS")]
        target: String,
        /// Fields to keep, in order; -a,b drops instead
        #[arg(long, value_name = "A,B", allow_hyphen_values = true)]
        fields: Option<String>,
    },
    /// List a class's vtable slots and what each holds
    #[command(mut_arg("limit", uncapped))]
    Slots {
        /// A class name
        #[arg(value_name = "CLASS")]
        target: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List the members a class's methods read and write (this+offset in their C)
    #[command(mut_arg("limit", uncapped))]
    Fields {
        /// A class name
        #[arg(value_name = "CLASS")]
        target: String,
        #[command(flatten)]
        q: QueryOpts,
    },
}
