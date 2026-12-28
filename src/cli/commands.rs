//! Every command, and the arguments of those on databases and tools (the
//! others': `code`, `data`, `annotate`). Their doc comments are the help.

use clap::{Args, Subcommand};
use std::path::PathBuf;

use super::annotate::{CmtCmd, LvarCmd, PatchCmd, TagCmd, TypeCmd};
use super::code::{CgCmd, ClassCmd, DecArgs, DisArgs, FnCmd, XrefCmd};
use super::data::{FindCmd, MemCmd, StrCmd, SymCmd};
use super::{QueryOpts, uncapped};

/// A size as users write it: decimal, or hex with `0x` (`0x200`).
pub(super) fn size(s: &str) -> Result<usize, String> {
    let r = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => usize::from_str_radix(h, 16),
        None => s.parse(),
    };
    r.map_err(|_| "a size: 64, or 0x40".to_string())
}

/// Days, as `--unused` takes them: `60`, or `60d`.
fn days(s: &str) -> Result<u64, String> {
    s.strip_suffix('d')
        .unwrap_or(s)
        .parse()
        .map_err(|_| format!("{s:?} is no number of days (60, or 60d)"))
}

/// An address IDA can load a raw image at: hex, a multiple of 16.
fn paragraph(s: &str) -> Result<u64, String> {
    let h = s.strip_prefix("0x").or(s.strip_prefix("0X")).unwrap_or(s);
    match u64::from_str_radix(h, 16) {
        Ok(a) if a % 16 == 0 => Ok(a),
        Ok(_) => Err("IDA loads an image at a multiple of 0x10".into()),
        Err(_) => Err(format!("{s:?} is no address")),
    }
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Open a binary, a kernelcache, a dyld shared cache or an .i64
    Open(OpenArgs),
    /// Show the database summary
    Info {
        /// Count defined strings too
        #[arg(long)]
        strings: bool,
        /// Fields to keep, in order; -a,b drops instead
        #[arg(long, value_name = "A,B", allow_hyphen_values = true)]
        fields: Option<String>,
    },
    /// List the workspace's databases
    #[command(mut_arg("limit", uncapped))]
    Ls {
        /// Every database in rda's store too (other workspaces', kernels')
        #[arg(long)]
        all: bool,
        /// Open a copy of each save with IDA: is it readable (seconds each)
        #[arg(long)]
        check: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Delete databases rda made
    Rm {
        /// Aliases, binaries or .i64s in rda's store: all are deleted, or none (an alias goes alone while another names its database)
        #[arg(value_name = "DB", required = true)]
        db: Vec<String>,
        /// Delete them although they hold work (what rda export writes)
        #[arg(long)]
        force: bool,
    },
    /// Delete what rda's store keeps that nothing needs
    Prune {
        /// Also the databases whose input is gone (moved, deleted, or another build there)
        #[arg(long)]
        gone: bool,
        /// Also the databases no command used for DAYS days, and copies set aside that long ago
        #[arg(long, value_name = "DAYS", value_parser = days)]
        unused: Option<u64>,
        /// Delete databases although they hold work (what rda export writes); open ones stay
        #[arg(long)]
        force: bool,
        /// Say what would go, deleting nothing (and checking nothing)
        #[arg(short = 'n', long)]
        dry_run: bool,
        /// Delete without asking (needed where there is no terminal to ask on)
        #[arg(short = 'y', long, conflicts_with = "dry_run")]
        yes: bool,
    },
    /// Set or show the default database
    Use {
        /// An alias, a binary or an .i64
        #[arg(value_name = "DB")]
        db: Option<String>,
    },
    /// Save the database
    Save,
    /// Save the database and stop its IDA process
    Close {
        /// Discard changes since the last save
        #[arg(long)]
        no_save: bool,
        /// Stop it even when busy or stuck: SIGTERM (it saves as it exits),
        /// then SIGKILL (back to the last save; the rest set aside)
        #[arg(long)]
        force: bool,
    },
    /// List the IDA processes rda can reach, and what each runs
    #[command(mut_arg("limit", uncapped))]
    Status {
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Tag addresses to track work
    #[command(subcommand)]
    Tag(TagCmd),
    /// Patch bytes and write the patched binary
    #[command(subcommand)]
    Patch(PatchCmd),
    /// Write what was learned as rda commands
    Export {
        /// The file to write [default: stdout]; `rda batch FILE` restores it
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Compare with a fresh analysis of the input, kept as the baseline
        /// (a database opened before rda had one; as long as an open)
        #[arg(long)]
        fresh: bool,
        /// Write FILE although it holds settings the database lacks, or is
        /// another binary's export
        #[arg(long, requires = "out")]
        force: bool,
        /// For OTHER, another build's database: each address moved
        /// through `diff prog`'s matches (a function's entry, or an
        /// address in a function whose code is the same)
        #[arg(long = "for", value_name = "OTHER")]
        for_db: Option<String>,
    },
    /// Undo and redo writes
    Undo {
        /// List rda's writes in this IDA process, newest first
        #[arg(long, conflicts_with_all = ["redo", "num"])]
        list: bool,
        /// Bring back what the last undo reverted
        #[arg(long)]
        redo: bool,
        /// The last N writes (a batch's), or with --redo the last N undone
        #[arg(short = 'n', value_name = "N", default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
        num: u32,
    },

    /// Disassemble an address or a function
    #[command(mut_arg("limit", uncapped))]
    Dis(DisArgs),
    /// Decompile functions
    Dec(DecArgs),
    /// List, inspect, create and delete functions
    #[command(subcommand)]
    Fn(FnCmd),
    /// List, rename and retype a function's local variables
    #[command(subcommand)]
    Lvar(LvarCmd),
    /// List references to or from an address
    #[command(subcommand)]
    Xref(XrefCmd),
    /// Show a function's callers or callees
    #[command(subcommand)]
    Cg(CgCmd),
    /// List C++ classes and their vtables
    #[command(subcommand)]
    Class(ClassCmd),
    /// Describe addresses
    #[command(mut_arg("limit", uncapped))]
    Addr {
        /// Addresses or names (rda help targets)
        #[arg(value_name = "ADDR", required = true)]
        targets: Vec<String>,
        #[command(flatten)]
        q: QueryOpts,
    },

    /// Show segments and read memory
    #[command(subcommand)]
    Mem(MemCmd),
    /// List, rename and remove symbols
    #[command(subcommand)]
    Sym(SymCmd),
    /// List strings and where they are used
    #[command(subcommand)]
    Str(StrCmd),
    /// List, show, create, edit and apply types
    #[command(subcommand)]
    Type(TypeCmd),
    /// List, set and remove comments
    #[command(subcommand)]
    Cmt(CmtCmd),
    /// Search strings, bytes, constants, instructions, calls and C
    #[command(subcommand)]
    Find(FindCmd),

    /// Compare functions, data, databases or kernelcaches
    #[command(subcommand)]
    Diff(DiffCmd),
    /// Run Python in the database
    #[command(mut_arg("limit", uncapped))]
    Py(PyArgs),
    /// Run rda commands from a file
    Batch {
        /// Commands without the leading rda, one per line (- or none: stdin)
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,
        /// Run the rest after a failing line
        #[arg(long)]
        keep_going: bool,
    },

    /// Show and change settings
    Cfg {
        #[command(subcommand)]
        action: Option<CfgCmd>,
    },
    /// Check IDA, ida-nexus and rda's directories
    Doctor,
    /// Install or remove rda's plugin for IDA's GUI
    #[command(subcommand)]
    Gui(GuiCmd),
    /// Show help for a command or a topic
    Help {
        /// A command (fn ls) or a topic
        #[arg(value_name = "TOPIC")]
        topic: Vec<String>,
    },
}

#[derive(Args, Debug)]
pub struct OpenArgs {
    /// A binary (its database goes to rda's store), an .i64, a kernelcache, a dyld shared
    /// cache's top-level file, or an alias of .rda.toml [default: -d's database, else the
    /// workspace's default]
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// A kernelcache's kext to load with the kernel and the kexts it links against
    #[arg(long, value_name = "BUNDLE")]
    pub kext: Vec<String>,
    /// A dyld shared cache's image to load (an install path, or its last part: BiometricSupport)
    #[arg(long, value_name = "IMAGE", conflicts_with = "kext")]
    pub image: Vec<String>,
    /// A fat Mach-O's slice to open (arm64, x86_64, …; IDA takes the first unasked)
    #[arg(long, value_name = "ARCH", conflicts_with_all = ["kext", "image"])]
    pub arch: Option<String>,
    /// A raw image's processor, as IDA names it (arm:ARMv7-M, mipsb, ppc; `ida -p`)
    #[arg(long, value_name = "NAME", conflicts_with_all = ["kext", "image", "arch"])]
    pub processor: Option<String>,
    /// The address a raw image is loaded at [default: 0]
    #[arg(long, value_name = "ADDR", value_parser = paragraph, conflicts_with_all = ["kext", "image", "arch"])]
    pub base: Option<u64>,
    /// A Linux module's kernel, whose types its own go with: the vmlinux it was built with, or
    /// /sys/kernel/btf/vmlinux [default: the running or an installed kernel of its release]
    #[arg(long, value_name = "VMLINUX", conflicts_with_all = ["kext", "image", "arch", "no_recover"])]
    pub btf: Option<PathBuf>,
    /// Alias in .rda.toml [default: the file's name, or the kext's or image's]
    #[arg(long, value_name = "ALIAS")]
    pub name: Option<String>,
    /// Leave .rda.toml alone: no alias, no default; -d names it by its path
    #[arg(long, conflicts_with = "name")]
    pub no_alias: bool,
    /// Skip the recovery passes (plain IDA)
    #[arg(long)]
    pub no_recover: bool,
    /// Run the recovery passes again
    #[arg(long, conflicts_with = "no_recover")]
    pub recover: bool,
    /// Build the database again from the input, the old one moved aside (a damaged save)
    #[arg(long)]
    pub fresh: bool,
}

#[derive(Args, Debug)]
pub struct PyArgs {
    /// Python code; - reads it from stdin, as no CODE and no -F does
    #[arg(value_name = "CODE", conflicts_with = "file")]
    pub code: Option<String>,
    /// Run this file (-: stdin)
    #[arg(short = 'F', long = "file", value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// Arguments for the code: its `args`, and sys.argv[1:]
    #[arg(last = true, value_name = "ARGS")]
    pub args: Vec<String>,
    #[command(flatten)]
    pub q: QueryOpts,
}

#[derive(Subcommand, Debug)]
pub enum DiffCmd {
    /// Diff the decompiled C of two functions (unified diff)
    Fn {
        /// A function here
        #[arg(value_name = "FUNC")]
        target: String,
        /// Another function here [default: FUNC in --vs]
        #[arg(value_name = "FUNC_B")]
        other_fn: Option<String>,
        /// The other database: an alias or a path, as -d takes
        #[arg(long, value_name = "OTHER")]
        vs: Option<String>,
        /// Lines of context
        #[arg(short = 'U', long = "unified", value_name = "N", default_value_t = 3)]
        unified: usize,
        /// Mask what differs between builds: addresses, made-up names, v1 variables
        #[arg(long)]
        normalize: bool,
        /// Only the similarity and the lines added and removed
        #[arg(long)]
        stat: bool,
        /// The functions it calls too, N calls deep: one row per function whose C differs (normalized), or that only one side calls
        #[arg(long, value_name = "N", conflicts_with_all = ["stat", "unified"], value_parser = clap::value_parser!(u32).range(1..))]
        depth: Option<u32>,
    },
    /// Diff two byte ranges: the runs that differ
    #[command(mut_arg("limit", uncapped))]
    Data {
        /// An address or name (rda help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// Bytes
        #[arg(value_name = "LEN", value_parser = size)]
        len: usize,
        /// The other database: an alias or a path, as -d takes
        #[arg(long, value_name = "OTHER", required_unless_present = "vs_addr")]
        vs: Option<String>,
        /// The other side's address [default: ADDR]; without --vs, in this database
        #[arg(long, value_name = "ADDR")]
        vs_addr: Option<String>,
        /// ptr: compare pointers by what they point to (a vtable across builds)
        #[arg(long = "as", value_name = "TYPE", value_parser = ["ptr"], hide_possible_values = true)]
        as_type: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find addresses in OTHER, another build: a function's match, an instruction's, a global's
    #[command(mut_arg("limit", uncapped))]
    Addr {
        /// Addresses or names (rda help targets; - reads them from stdin, a line each)
        #[arg(value_name = "ADDR", required = true)]
        targets: Vec<String>,
        /// The other build's database: an alias or a path, as -d takes
        #[arg(long, value_name = "OTHER")]
        vs: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Match every function with OTHER's
    Prog {
        /// The other database: an alias or a path, as -d takes
        #[arg(long, value_name = "OTHER")]
        vs: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List the kexts another kernelcache changed, or one's changed functions (no IDA)
    Images {
        /// List this image's functions: a bundle id, or the last part of one
        image: Option<String>,
        /// The other kernelcache: a file, or a database of one
        #[arg(long, value_name = "OTHER")]
        vs: String,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum GuiCmd {
    /// Install the plugin in IDA's user directory
    Install,
    /// Remove the plugin
    Uninstall,
}

#[derive(Subcommand, Debug)]
pub enum CfgCmd {
    /// List every setting, its value and where it comes from
    Ls,
    /// Print one setting's value
    Get {
        /// A setting (rda cfg lists them)
        key: String,
    },
    /// Set a setting in the global config file (--local: the workspace's)
    Set {
        /// A setting (rda cfg lists them)
        key: String,
        /// Its value
        value: String,
        /// In the workspace's .rda.toml, for this workspace only
        #[arg(long)]
        local: bool,
    },
    /// Remove a setting from the global config file (--local: the workspace's)
    Unset {
        /// A setting (rda cfg lists them)
        key: String,
        /// From the workspace's .rda.toml
        #[arg(long)]
        local: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, command};
    use clap::Parser;
    use std::assert_matches;

    #[test]
    fn unused_takes_days() {
        assert_eq!(days("60"), Ok(60));
        assert_eq!(days("60d"), Ok(60));
        assert_eq!(days("0"), Ok(0));
        assert!(days("2w").is_err() && days("-1").is_err());
        let c = Cli::try_parse_from(["rda", "prune", "--unused", "30d", "-n"]).unwrap();
        assert_matches!(
            c.command,
            Commands::Prune {
                unused: Some(30),
                dry_run: true,
                gone: false,
                force: false,
                yes: false
            }
        );
        // rm takes several, and at least one
        let c = Cli::try_parse_from(["rda", "rm", "a", "b"]).unwrap();
        assert_matches!(c.command, Commands::Rm { ref db, .. } if db == &["a", "b"]);
        assert!(Cli::try_parse_from(["rda", "rm"]).is_err());
    }

    #[test]
    fn sizes_take_hex() {
        assert_eq!(size("0x200"), Ok(0x200));
        assert_eq!(size("64"), Ok(64));
        assert!(size("4k").is_err());
    }

    #[test]
    fn cli_definition_is_valid() {
        command().debug_assert();
    }
}
