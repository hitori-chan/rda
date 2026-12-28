//! The help: its colors, the commands' groups in `rda --help`, the
//! examples under a command's, and the layout around clap's.

use clap::CommandFactory;
use clap::builder::StyledStr;
use clap::builder::styling::{AnsiColor, Effects, Style, Styles};

use super::Cli;

/// Help colors, as cargo's: bold green headings, bold cyan literals.
pub const STYLES: Styles = Styles::styled()
    .header(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .usage(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .literal(AnsiColor::Cyan.on_default().effects(Effects::BOLD))
    .placeholder(AnsiColor::Cyan.on_default())
    .error(AnsiColor::Red.on_default().effects(Effects::BOLD))
    .valid(AnsiColor::Cyan.on_default().effects(Effects::BOLD))
    .invalid(AnsiColor::Yellow.on_default().effects(Effects::BOLD));

/// The command groups of `rda --help`, in order. Names and descriptions
/// come from the definitions; every visible command is in exactly one group
/// (unit test).
const GROUPS: &[(&str, &[&str])] = &[
    (
        "Database",
        &[
            "open", "info", "ls", "use", "save", "close", "status", "rm", "prune",
        ],
    ),
    ("Code", &["dis", "dec", "fn", "xref", "cg", "addr", "class"]),
    ("Data", &["mem", "sym", "str", "type", "find"]),
    (
        "Annotate",
        &["lvar", "cmt", "tag", "patch", "undo", "export"],
    ),
    ("Tools", &["diff", "py", "batch"]),
    ("Setup", &["cfg", "doctor", "gui", "help"]),
];

/// Examples under a command's help: its path, then (command line, what it
/// does). Every path is a command (unit test).
const EXAMPLES: &[(&str, &[(&str, &str)])] = &[
    (
        "open",
        &[
            (
                "rda open kext.macho",
                "a binary: its database goes to rda's store",
            ),
            (
                "rda open kc.km --kext AGXG15C",
                "a kernelcache's kext, with the kernel",
            ),
            (
                "rda open dyld_shared_cache_arm64e --image BiometricSupport",
                "a dyld shared cache's image",
            ),
            (
                "rda open universal.bin --arch arm64",
                "a fat Mach-O's arm64 slice (alias universal_arm64)",
            ),
            (
                "rda open dm-mod.ko --btf vmlinux",
                "a Linux module, with the types of the kernel it was built for",
            ),
            (
                "rda open AGXG15C",
                "again, by its alias: the passes a newer rda added",
            ),
            (
                "rda open x.macho --no-alias",
                "for one task: `rda -d x.macho …` names it, .rda.toml is left alone",
            ),
        ],
    ),
    (
        "prune",
        &[
            (
                "rda prune",
                "list what nothing needs (previous saves, failed opens' folders, C kept for older saves) and ask",
            ),
            (
                "rda prune --gone --yes",
                "and the databases whose input is gone, unasked",
            ),
            (
                "rda prune --unused 60 -n",
                "what would go with those no command used for 60 days",
            ),
        ],
    ),
    (
        "dis",
        &[
            ("rda dis main", "all of a function"),
            ("rda dis 401000 -n 40", "40 instructions from an address"),
            ("rda dis main+0x2c -C 5", "5 on each side, > marking it"),
            ("rda dis main -n 10", "its first 10 instructions"),
        ],
    ),
    (
        "dec",
        &[
            ("rda dec main", "its C, plain, with the fold rules"),
            ("rda dec main --lines 120:180", "lines 120 to 180, numbered"),
            (
                "rda dec main --grep timeout -C 2",
                "matching lines, 2 around each",
            ),
            ("rda dec --at 401234", "the statement holding an address"),
            ("rda dec F G H --out dir/", "one file per function"),
            (
                "rda fn ls init | rda dec - --out dir/",
                "the functions a list names (-: stdin)",
            ),
        ],
    ),
    (
        "fn mem",
        &[
            (
                "rda fn mem main -f 'base = this'",
                "the fields of this it reads and writes",
            ),
            (
                "rda fn mem main -f 'kind = store' --sort offset",
                "what it writes where, and the value",
            ),
            (
                "rda fn mem main -f 'kind = load' --fields expr,use",
                "what it reads, and where each value goes",
            ),
            (
                "rda fn mem main --depth 2 -f 'kind = store'",
                "its writes and its callees', in order, arguments put in",
            ),
            (
                "rda fn mem main --depth 1 --via reg_read",
                "each call of an accessor too, with its arguments",
            ),
        ],
    ),
    (
        "class slots",
        &[
            ("rda class slots Foo", "slot by slot: what each holds"),
            (
                "rda class slots Foo -f 'slot = 0x190'",
                "one slot (0x… compares as a number)",
            ),
            (
                "rda class slots Foo -f 'target ^ Foo::'",
                "the slots Foo fills itself: its overrides, its new methods",
            ),
        ],
    ),
    (
        "class fields",
        &[
            (
                "rda class fields Foo",
                "this+offset its methods read and write",
            ),
            (
                "rda class fields Foo -f 'writes > 0'",
                "the members Foo's methods write",
            ),
        ],
    ),
    (
        "xref",
        &[
            (
                "rda xref to Foo::bar",
                "calls (virtual too), jumps, data references",
            ),
            (
                "rda xref to Foo::vtable+0x20",
                "the calls through one vtable slot",
            ),
            (
                "rda xref to '*(*(g_dev + 0x10) + 4)'",
                "reads and writes through global pointers",
            ),
            (
                "rda xref to 'g_tbl[0x2D*$k + 0x50]'",
                "a field of every element of a table",
            ),
            (
                "rda xref to '*($p + 0x280)' -f 'kind = write'",
                "stores at an offset through any pointer",
            ),
            (
                "rda xref to Drv::start --in family",
                "its calls in another image's database",
            ),
            (
                "rda xref from main -f 'kind = call'",
                "what a function calls",
            ),
        ],
    ),
    (
        "cg",
        &[(
            "rda cg callers Foo::bar --depth 3 -o tree",
            "the call chains above a function",
        )],
    ),
    (
        "mem read",
        &[
            (
                "rda mem read Foo::vtable --as ptr -n 8",
                "pointers, with their targets",
            ),
            (
                "rda mem read 401000 --as my_struct",
                "a structure, field by field",
            ),
            (
                "rda mem read 401000 --as 'struct { char *name; u32 id; }' -n 20",
                "a table, a record a row: the text name points at",
            ),
            (
                "rda mem read 401000 0x40 --as u32",
                "64 bytes as u32 values",
            ),
        ],
    ),
    (
        "type",
        &[
            (
                "rda type create 'struct S { int n; char *p; };'",
                "types from C",
            ),
            (
                "rda type field Foo 0x40 ring 'Ring *'",
                "the member at an offset",
            ),
            (
                "rda type apply main 'int (int argc, char **argv)'",
                "a prototype",
            ),
        ],
    ),
    (
        "find",
        &[
            (
                "rda find const 0x1e58",
                "operands, values built in registers, data",
            ),
            (
                "rda find insn 'msr ttbr0_el1'",
                "instruction text, any case and spacing",
            ),
            (
                "rda find sysreg S3_6_C15_C1_5 --write",
                "a system register's writes, by encoding or name",
            ),
            ("rda find bytes '7f 23 ?? d5'", "a byte pattern"),
            (
                "rda find calls Foo::bar",
                "its call sites, virtual ones too",
            ),
            (
                "rda find calls trace --args -f 'arg0 = 0x2b'",
                "the calls passing 0x2b first",
            ),
            (
                "rda find c 'g_state + 0x48) = '",
                "lines of the decompiled C, every function",
            ),
            (
                "rda find c --regex '0x550\\) [|&]?= ' -f 'function ~ init'",
                "a regular expression, in the functions whose name has init",
            ),
        ],
    ),
    (
        "tag",
        &[
            ("rda tag add F decoded", "mark a function"),
            ("rda tag ls decoded --count", "how many have the tag"),
            ("rda fn ls -f 'NOT tags'", "the functions not tagged yet"),
        ],
    ),
    (
        "patch",
        &[
            ("rda patch nop fffffe0008e852fc", "NOP one instruction"),
            ("rda patch bytes main+0x10 '20 00 80 52'", "write bytes"),
            (
                "rda patch asm main+0x10 'MOV W0, #0; RETAB'",
                "assemble, by llvm-mc",
            ),
            (
                "rda patch export patched.macho",
                "the binary with the patches",
            ),
        ],
    ),
    (
        "export",
        &[
            (
                "rda export --out notes.rda",
                "names, types, comments, … as commands",
            ),
            (
                "rda batch notes.rda -d fresh --keep-going",
                "restore them in another database",
            ),
            (
                "rda export --for next --out next.rda",
                "the same for another build's database (diff prog's matches)",
            ),
        ],
    ),
    (
        "diff",
        &[
            (
                "rda diff prog --vs old -f changed",
                "matched functions whose code differs",
            ),
            (
                "rda diff images --vs new.kc -d old.kc",
                "the kexts another kernelcache changed (no IDA)",
            ),
            (
                "rda diff fn main --vs old --normalize",
                "one function's C, line by line",
            ),
            (
                "rda diff fn main --vs old --depth 2",
                "it and its callees: the functions whose C differs",
            ),
        ],
    ),
    (
        "py",
        &[
            (
                "rda py '[row({\"name\": qualified(f)}) for f in functions()]'",
                "rows: -f, --fields and -o apply",
            ),
            (
                "rda py -F decode.py -- 0x1000 64",
                "a script file; args (and sys.argv[1:]) holds the words after --",
            ),
        ],
    ),
];

/// The full command tree: the derive, the grouped top-level help, the
/// examples, and a global-options footer on every subcommand's help (the
/// global flags are hidden there to keep it short).
#[must_use]
pub fn command() -> clap::Command {
    let root = Cli::command();
    let footer = global_footer(&root);
    let menu = menu(&root);
    fn add(c: clap::Command, path: &str, footer: &StyledStr) -> clap::Command {
        let path = if path.is_empty() {
            c.get_name().to_string()
        } else {
            format!("{path} {}", c.get_name())
        };
        let after = match EXAMPLES.iter().find(|e| e.0 == path) {
            Some((_, lines)) => {
                let mut t = examples(lines);
                t.push_str("\n\n");
                t.push_str(&footer.ansi().to_string());
                StyledStr::from(t)
            }
            None => footer.clone(),
        };
        c.after_help(after)
            .mut_subcommands(|s| add(s, &path, footer))
    }
    root.mut_subcommands(|s| add(s, "", &footer))
        .override_usage(format!(
            "{lit}rda{lit:#} [OPTIONS] <COMMAND>",
            lit = STYLES.get_literal()
        ))
        .help_template(menu)
}

/// `rda --help`, as rustup's: what rda is, usage, the commands by group,
/// then the global options. The version is `--version`'s.
fn menu(root: &clap::Command) -> StyledStr {
    let (head, lit) = (STYLES.get_header(), STYLES.get_literal());
    let mut out = String::from("{about-with-newline}\n{usage-heading} {usage}\n");
    let commands: Vec<&clap::Command> = root.get_subcommands().collect();
    let w = commands
        .iter()
        .map(|c| c.get_name().chars().count())
        .max()
        .unwrap_or(0);
    for (heading, names) in GROUPS {
        out.push_str(&format!("\n{head}{heading}:{head:#}\n"));
        for c in names
            .iter()
            .filter_map(|n| commands.iter().find(|c| c.get_name() == *n))
        {
            let l = c.get_name();
            let pad = " ".repeat(w - l.chars().count());
            let about = c.get_about().map_or_default(ToString::to_string);
            out.push_str(&format!("  {lit}{l}{lit:#}{pad}  {about}\n"));
        }
    }
    out.push_str(&format!("\n{head}Options:{head:#}\n"));
    let mut opts: Vec<(String, String, String)> = root
        .get_arguments()
        .filter(|a| a.is_global_set())
        .map(|a| (flag_text(a, false), flag_text(a, true), help_text(a)))
        .collect();
    for (long, short, help) in [
        ("help", 'h', "Print help"),
        ("version", 'V', "Print version"),
    ] {
        let plain = format!("-{short}, --{long}");
        opts.push((plain.clone(), format!("{lit}{plain}{lit:#}"), help.into()));
    }
    let w = opts.iter().map(|o| o.0.chars().count()).max().unwrap_or(0);
    for (plain, styled, help) in &opts {
        let pad = " ".repeat(w - plain.chars().count());
        out.push_str(&format!("  {styled}{pad}  {help}\n"));
    }
    out.push_str(
        "\nA database opens with the first command that uses it, is saved after each\n\
         change, and closes by itself when idle: a session needs no open, save or close.\n",
    );
    out.push_str(&format!(
        "\nSee '{lit}rda help <command>{lit:#}' for more on a command,\n\
         and '{lit}rda help targets|filter|formats|py|workspace{lit:#}' for the syntax.\n"
    ));
    StyledStr::from(out)
}

/// `-d, --db <DB>`, styled or plain.
fn flag_text(a: &clap::Arg, styled: bool) -> String {
    let (lit, ph) = if styled {
        (*STYLES.get_literal(), *STYLES.get_placeholder())
    } else {
        (Style::new(), Style::new())
    };
    let mut t = match (a.get_short(), a.get_long()) {
        (Some(s), Some(l)) => format!("{lit}-{s}{lit:#}, {lit}--{l}{lit:#}"),
        (None, Some(l)) => format!("    {lit}--{l}{lit:#}"),
        (Some(s), None) => format!("{lit}-{s}{lit:#}"),
        (None, None) => String::new(),
    };
    if a.get_action().takes_values() {
        for v in a.get_value_names().unwrap_or_default() {
            t.push_str(&format!(" {ph}<{v}>{ph:#}"));
        }
    }
    t
}

fn help_text(a: &clap::Arg) -> String {
    a.get_help().map_or_default(ToString::to_string)
}

/// A command's examples: a heading, then each command line and what it
/// does, aligned.
fn examples(lines: &[(&str, &str)]) -> String {
    let (head, lit) = (STYLES.get_header(), STYLES.get_literal());
    let w = lines.iter().map(|l| l.0.chars().count()).max().unwrap_or(0);
    let mut out = format!("{head}Examples:{head:#}");
    for (cmd, what) in lines {
        let pad = " ".repeat(w - cmd.chars().count());
        out.push_str(&format!("\n  {lit}{cmd}{lit:#}{pad}  {what}"));
    }
    out
}

/// One line under every subcommand's help naming the global flags.
fn global_footer(root: &clap::Command) -> StyledStr {
    let (head, lit) = (STYLES.get_header(), STYLES.get_literal());
    let flags: Vec<String> = root
        .get_arguments()
        .filter(|a| a.is_global_set())
        .filter_map(|a| {
            let f = match (a.get_short(), a.get_long()) {
                (Some(s), _) => format!("-{s}"),
                (None, Some(l)) => format!("--{l}"),
                (None, None) => return None,
            };
            Some(format!("{lit}{f}{lit:#}"))
        })
        .collect();
    StyledStr::from(format!(
        "{head}Global options:{head:#} {} (rda --help)",
        flags.join(" ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_is_brief() {
        let help = command().render_help().to_string();
        let head = "IDA from the command line\n\nUsage: rda [OPTIONS] <COMMAND>\n\nDatabase:\n";
        assert!(help.starts_with(head), "{help}");
        // every command on a line of its own, its description one short line
        for c in Cli::command().get_subcommands() {
            let about = c.get_about().map_or_default(ToString::to_string);
            let line = format!("  {:<6}  {about}\n", c.get_name());
            assert!(help.contains(&line), "{line}");
            assert!(about.len() <= 60 && !about.contains(':'), "{about}");
        }
        assert!(help.ends_with("for the syntax.\n"), "{help}");
    }

    #[test]
    fn every_command_in_one_group() {
        let root = Cli::command();
        for c in root.get_subcommands() {
            let n = GROUPS
                .iter()
                .filter(|g| g.1.contains(&c.get_name()))
                .count();
            assert_eq!(n, 1, "{} is in {n} groups", c.get_name());
        }
        for (_, names) in GROUPS {
            for n in *names {
                assert!(
                    root.find_subcommand(n).is_some(),
                    "group names {n}, which isn't a command"
                );
            }
        }
    }

    #[test]
    fn examples_name_commands() {
        let root = Cli::command();
        for (path, lines) in EXAMPLES {
            let mut c = &root;
            for w in path.split(' ') {
                c = c
                    .find_subcommand(w)
                    .unwrap_or_else(|| panic!("examples for {path}: no {w}"));
            }
            assert!(lines[0].0.starts_with(&format!("rda {path}")), "{path}");
            for (cmd, _) in *lines {
                let word = cmd.split(' ').nth(1).unwrap_or_default();
                assert!(root.find_subcommand(word).is_some(), "{cmd}");
            }
        }
    }

    #[test]
    fn subcommand_help_is_short() {
        let mut c = command();
        c.build();
        let help = c
            .find_subcommand_mut("fn")
            .and_then(|f| f.find_subcommand_mut("ls"))
            .unwrap()
            .render_help()
            .to_string();
        assert!(help.contains("List options:"), "{help}");
        assert!(
            help.contains("Global options: -d -o --json -q -v --timeout"),
            "{help}"
        );
        assert!(!help.contains("--db <DB>"), "{help}");
    }
}
