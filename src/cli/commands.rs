//! Every command and its arguments. Their doc comments are the help.

use clap::{Args, Subcommand};
use std::path::PathBuf;

use super::{QueryOpts, uncapped};

/// A size as users write it: decimal, or hex with `0x` (`0x200`).
fn size(s: &str) -> Result<usize, String> {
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
    Open {
        /// A binary (its database goes to rda's store), an .i64, a kernelcache, a dyld shared
        /// cache's top-level file, or an alias of .rda.toml [default: -d's database, else the
        /// workspace's default]
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,
        /// A kernelcache's kext to load with the kernel and the kexts it links against
        #[arg(long, value_name = "BUNDLE")]
        kext: Vec<String>,
        /// A dyld shared cache's image to load (an install path, or its last part: BiometricSupport)
        #[arg(long, value_name = "IMAGE", conflicts_with = "kext")]
        image: Vec<String>,
        /// A fat Mach-O's slice to open (arm64, x86_64, …; IDA takes the first unasked)
        #[arg(long, value_name = "ARCH", conflicts_with_all = ["kext", "image"])]
        arch: Option<String>,
        /// A raw image's processor, as IDA names it (arm:ARMv7-M, mipsb, ppc; `ida -p`)
        #[arg(long, value_name = "NAME", conflicts_with_all = ["kext", "image", "arch"])]
        processor: Option<String>,
        /// The address a raw image is loaded at [default: 0]
        #[arg(long, value_name = "ADDR", value_parser = paragraph, conflicts_with_all = ["kext", "image", "arch"])]
        base: Option<u64>,
        /// A Linux module's kernel, whose types its own go with: the vmlinux it was built with, or
        /// /sys/kernel/btf/vmlinux [default: the running or an installed kernel of its release]
        #[arg(long, value_name = "VMLINUX", conflicts_with_all = ["kext", "image", "arch", "no_recover"])]
        btf: Option<PathBuf>,
        /// Alias in .rda.toml [default: the file's name, or the kext's or image's]
        #[arg(long, value_name = "ALIAS")]
        name: Option<String>,
        /// Leave .rda.toml alone: no alias, no default; -d names it by its path
        #[arg(long, conflicts_with = "name")]
        no_alias: bool,
        /// Skip the recovery passes (plain IDA)
        #[arg(long)]
        no_recover: bool,
        /// Run the recovery passes again
        #[arg(long, conflicts_with = "no_recover")]
        recover: bool,
        /// Build the database again from the input, the old one moved aside (a damaged save)
        #[arg(long)]
        fresh: bool,
    },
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
pub struct DisArgs {
    /// An address, or a function (its name or entry: all of it)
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
        /// A function, or an address in it
        #[arg(value_name = "FUNC")]
        target: String,
    },
}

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
    /// Assemble INSN at ADDR: x86 by IDA's assembler, AArch64 by llvm-mc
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
    /// Match every function with OTHER's (BinDiff)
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
