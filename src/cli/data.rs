//! The commands that read data, and find: mem, sym, str, find.

use clap::Subcommand;

use super::commands::size;
use super::{QueryOpts, uncapped};

#[derive(Subcommand, Debug)]
pub enum MemCmd {
    /// List segments
    #[command(mut_arg("limit", uncapped))]
    Map {
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Read bytes as a hexdump, or N typed values
    #[command(mut_arg("limit", uncapped))]
    Read {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// Bytes to dump, or with --as to read as values [default: 64; --as: one value]
        #[arg(value_name = "SIZE", value_parser = size)]
        size: Option<usize>,
        /// u8…u64, i8…i64, f32, f64, ptr, a database type or a layout inline ('struct { u32 n; void *fn; }'); T[N]: N, a structure's one row a record
        #[arg(long = "as", value_name = "TYPE")]
        as_type: Option<String>,
        /// Values to read with --as [default: 1, or what SIZE holds]
        #[arg(short = 'n', value_name = "N", requires = "as_type")]
        num: Option<usize>,
        /// ADDR is an offset in the input file
        #[arg(long)]
        file_offset: bool,
        /// The input file's bytes there, not the database's (a loader's own values, a patch)
        #[arg(long)]
        file_bytes: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum SymCmd {
    /// List symbols
    Ls {
        /// Part of the name, any case (* is any text), or a regular expression written as one ('a|b', '^X')
        #[arg(value_name = "PATTERN")]
        pattern: Option<String>,
        /// IDA's made-up names too (sub_…, loc_…, off_…)
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Name ADDR: a function, a global or a label
    Rename {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// The new name
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Remove the name at ADDR (IDA's comes back: sub_…)
    Rm {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
    },
    /// Name the calls into other images as OTHER names them
    Copy {
        /// A kernelcache file (for a kext thinned out of it), or a database that holds those images
        #[arg(value_name = "OTHER")]
        other: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum StrCmd {
    /// List defined strings
    Ls {
        /// Part of the text, any case, or a regular expression written as one ('a|b', '^X')
        #[arg(value_name = "PATTERN")]
        pattern: Option<String>,
        /// Each one's references too (up to 16)
        #[arg(long)]
        refs: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum FindCmd {
    /// Find text: defined strings, then raw memory
    Str {
        /// The text, any case (defined strings, then raw memory)
        #[arg(value_name = "TEXT")]
        text: String,
        /// Each hit's references too (up to 16)
        #[arg(long)]
        refs: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find a byte pattern: "48 8b ?? 05" (4?: any low nibble)
    Bytes {
        /// Hex bytes, spaces optional
        #[arg(value_name = "HEX")]
        hex: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find a constant: operands, values built in registers, data
    Const {
        /// The value: 0x85930c04, 1234, -8
        #[arg(value_name = "VALUE", allow_negative_numbers = true)]
        value: String,
        /// Bytes it has in data [default: 4, or 8 when it needs them]
        #[arg(long, value_name = "N")]
        size: Option<u8>,
        /// A 64-bit value's 32-bit halves, each on its own (`half`: low, high)
        #[arg(long, conflicts_with = "size")]
        halves: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find instructions whose text contains PATTERN
    Insn {
        /// Part of an instruction as dis prints it, any case and spacing
        #[arg(value_name = "PATTERN")]
        pattern: String,
        /// PATTERN is a regular expression
        #[arg(long)]
        regex: bool,
        /// From this address
        #[arg(long, value_name = "ADDR")]
        start: Option<String>,
        /// Up to this address
        #[arg(long, value_name = "ADDR")]
        end: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find the reads and writes of an ARM64 system register (MRS, MSR)
    Sysreg {
        /// Its encoding (S3_5_C15_C6_2) or the name dis prints for it (TPIDR_EL1, DAIFSet)
        #[arg(value_name = "REG")]
        reg: String,
        /// Only the reads (MRS)
        #[arg(long, conflicts_with = "write")]
        read: bool,
        /// Only the writes (MSR)
        #[arg(long)]
        write: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find the calls of FUNC: direct, tail jumps, virtual, messages
    Calls {
        /// A function, a method (Class::method), a vtable slot (Class::vtable+0x10) or an Objective-C selector (save:)
        #[arg(value_name = "FUNC")]
        target: String,
        /// Each call's arguments as the decompiler shows them: arg0 (the first), arg1…
        #[arg(long)]
        args: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find crypto and checksum constants, and functions named for crypto
    Crypto {
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Search the decompiled C of every function
    C {
        /// Part of a line of the C as dec prints it, any case
        #[arg(value_name = "PATTERN")]
        pattern: String,
        /// PATTERN is a regular expression (Python's)
        #[arg(long)]
        regex: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
}
