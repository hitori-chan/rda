//! The commands that write: lvar, type, cmt, tag, patch.

use clap::Subcommand;
use std::path::PathBuf;

use super::commands::size;
use super::{QueryOpts, uncapped};

#[derive(Subcommand, Debug)]
pub enum LvarCmd {
    /// List a function's variables and arguments, as dec names them
    #[command(mut_arg("limit", uncapped))]
    Ls {
        /// A function (rda help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Rename a variable
    Rename {
        /// A function (rda help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        /// A variable or argument as dec names it, aN for the Nth argument, or where it lives (x20@ADDR)
        #[arg(value_name = "VAR")]
        var: String,
        /// Its new name
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Set a variable's type
    Retype {
        /// A function (rda help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        /// A variable or argument as dec names it, aN for the Nth argument, or where it lives (x20@ADDR)
        #[arg(value_name = "VAR")]
        var: String,
        /// A C type: "AGXFirmware *"
        #[arg(value_name = "TYPE")]
        r#type: String,
    },
    /// Comment a variable, beside its declaration in dec
    Cmt {
        /// A function (rda help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        /// A variable or argument as dec names it, aN for the Nth argument, or where it lives (x20@ADDR)
        #[arg(value_name = "VAR")]
        var: String,
        /// The comment; '' removes it
        #[arg(value_name = "TEXT")]
        text: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum TypeCmd {
    /// List types
    Ls {
        /// Part of the name, any case (* is any text), or a regular expression written as one ('a|b', '^X')
        #[arg(value_name = "PATTERN")]
        pattern: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Show types as C
    Get {
        /// Type names
        #[arg(value_name = "TYPE", required = true)]
        targets: Vec<String>,
    },
    /// Create types from C, replacing those of the same name
    Create {
        /// C declarations; - reads them from stdin, as no C and no -F does
        #[arg(value_name = "C", conflicts_with = "file")]
        c: Option<String>,
        /// A C header (-: stdin)
        #[arg(short = 'F', long = "file", value_name = "FILE")]
        file: Option<PathBuf>,
    },
    /// Delete types
    Rm {
        /// Type names
        #[arg(value_name = "TYPE", required = true)]
        targets: Vec<String>,
    },
    /// Set or remove the member at an offset of a structure
    Field {
        /// A structure's name
        #[arg(value_name = "STRUCT")]
        r#struct: String,
        /// Its byte offset: 0x550
        #[arg(value_name = "OFFSET")]
        offset: String,
        /// The member's name
        #[arg(value_name = "NAME")]
        name: Option<String>,
        /// A C type: "AGXFirmware *"
        #[arg(value_name = "TYPE")]
        r#type: Option<String>,
        /// Remove the member there
        #[arg(long, conflicts_with_all = ["name", "type"])]
        rm: bool,
    },
    /// Set a function's prototype, or the type of data
    Apply {
        /// An address or a function (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// A type ("AGXFoo", "unsigned int[4]") or a prototype ("int f(char *s)")
        #[arg(value_name = "TYPE")]
        r#type: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum CmtCmd {
    /// List comments
    Ls {
        /// Part of the text, any case, or a regular expression written as one ('a|b', '^X')
        #[arg(value_name = "PATTERN")]
        pattern: Option<String>,
        /// IDA's own too (a header's field notes)
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Set the comment at ADDR
    Set {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// The comment
        #[arg(value_name = "TEXT")]
        text: String,
        /// line (default), repeatable, func, dec (in the decompiled C)
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
    },
    /// Remove the comments at ADDR
    Rm {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// Only this kind: line, repeatable, func or dec
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum TagCmd {
    /// Tag ADDR (a function, a global, any address)
    Add {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// One word each: decoded, todo, hw.power
        #[arg(value_name = "TAG", required = true)]
        tags: Vec<String>,
    },
    /// Remove tags from ADDR (no TAG: all of them)
    Rm {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// The tags to remove
        #[arg(value_name = "TAG")]
        tags: Vec<String>,
    },
    /// List tagged addresses; TAG: those with it
    Ls {
        /// A tag
        #[arg(value_name = "TAG")]
        tag: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum PatchCmd {
    /// Write bytes at ADDR
    Bytes {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// Hex bytes, spaces optional: "1f 20 03 d5"
        #[arg(value_name = "HEX")]
        hex: String,
    },
    /// Replace N instructions from ADDR with NOPs (x86, ARM, Thumb)
    Nop {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// Instructions [default: 1]
        #[arg(short = 'n', value_name = "N")]
        num: Option<usize>,
    },
    /// Assemble INSN at ADDR, x86 or AArch64, by llvm-mc
    Asm {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// Instructions, `;` or a new line between, as `dis` prints them:
        /// a branch's target a name or an address (`#N`: an offset)
        #[arg(value_name = "INSN")]
        code: String,
    },
    /// List the patched ranges
    Ls {
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Revert the patched range holding ADDR, or LEN bytes from it
    Rm {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// Bytes [default: the whole patched range]
        #[arg(value_name = "LEN", value_parser = size)]
        len: Option<usize>,
    },
    /// Write the input binary, patches applied, to FILE
    Export {
        /// The file to write (never the input)
        #[arg(value_name = "FILE")]
        out: PathBuf,
        /// The binary to patch [default: the one rda opened]
        #[arg(long, value_name = "FILE")]
        input: Option<PathBuf>,
    },
}
