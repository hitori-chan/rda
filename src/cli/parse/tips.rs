//! What an argument rda doesn't take was meant for: tips with an error.

use super::{as_given, command_at, takes_next};
use crate::cli::command;
use crate::say::shell_word;

/// Flags people reach for that a command doesn't take: (command, flag,
/// what to do instead).
pub(super) const FLAG_TIPS: &[(&str, &str, &str)] = &[
    ("xref to", "--depth", "rda cg callers FUNC --depth N"),
    (
        "dec",
        "--refs",
        "rda fn mem FUNC lists its loads and stores; the C takes --lines, --grep, --at or --case",
    ),
    (
        "dec",
        "--depth",
        "rda fn mem FUNC --depth N: its loads and stores and its callees'",
    ),
    (
        "dec",
        "--limit",
        "--lines A:B: a part of the C (rda fn mem FUNC lists its loads and stores)",
    ),
    (
        "dec",
        "-f",
        "--grep RE: the C's lines matching it (rda fn mem FUNC lists its loads and stores)",
    ),
    ("dec", "--offset", "--lines A: from line A on"),
    ("dec", "--all", "--raw: the C with nothing folded"),
    (
        "mem read",
        "--file",
        "--file-bytes: what the input file has there",
    ),
    (
        "dis",
        "--offset",
        "ADDR is where it starts: rda dis ADDR -n N",
    ),
    (
        "patch export",
        "--out",
        "the file is positional: rda patch export FILE",
    ),
    (
        "dis",
        "--lines",
        "-n N: N instructions from ADDR; -C N: N before and after it; --end ADDR: up to it",
    ),
    (
        "dis",
        "--around",
        "-C N: N instructions on each side of ADDR",
    ),
    (
        "dis",
        "-A",
        "-n N: N instructions from ADDR; -C N: N on each side",
    ),
    ("dis", "-B", "-C N: N instructions on each side of ADDR"),
    (
        "dis",
        "--from",
        "ADDR is where it starts: rda dis ADDR --end ADDR",
    ),
    (
        "dis",
        "--start",
        "ADDR is where it starts: rda dis ADDR --end ADDR",
    ),
    ("dis", "--to", "--end ADDR: up to it, inclusive"),
    (
        "dis",
        "--size",
        "-n N: N instructions from ADDR; --end ADDR: up to it, inclusive",
    ),
    (
        "dis",
        "--len",
        "-n N: N instructions from ADDR; --end ADDR: up to it, inclusive",
    ),
    (
        "dis",
        "--length",
        "-n N: N instructions from ADDR; --end ADDR: up to it, inclusive",
    ),
    (
        "fn ls",
        "--grep",
        "PATTERN is part of the name, or a regular expression: no flag for it",
    ),
    (
        "fn ls",
        "--regex",
        "PATTERN is part of the name, or a regular expression: no flag for it",
    ),
    (
        "sym ls",
        "--grep",
        "PATTERN is part of the name, or a regular expression: no flag for it",
    ),
    (
        "sym ls",
        "--regex",
        "PATTERN is part of the name, or a regular expression: no flag for it",
    ),
    (
        "str ls",
        "--grep",
        "PATTERN is part of the text, or a regular expression: no flag for it",
    ),
    (
        "str ls",
        "--regex",
        "PATTERN is part of the text, or a regular expression: no flag for it",
    ),
    ("str", "-i", "rda str ls TEXT (any case)"),
    (
        "find str",
        "--regex",
        "a regular expression over the defined strings: rda str ls -f 'value =~ RE'",
    ),
    (
        "mem read",
        "--size",
        "SIZE is positional: rda mem read ADDR SIZE (bytes)",
    ),
    (
        "mem read",
        "--len",
        "SIZE is positional: rda mem read ADDR SIZE (bytes)",
    ),
    (
        "mem read",
        "--length",
        "SIZE is positional: rda mem read ADDR SIZE (bytes)",
    ),
    (
        "mem read",
        "--bytes",
        "SIZE is positional: rda mem read ADDR SIZE (bytes)",
    ),
    (
        "py",
        "-c",
        "the code is the argument: rda py 'CODE'; or rda py -F FILE, rda py - (stdin)",
    ),
];

/// `--count N`: a count is of rows, and takes no number; what N was for.
fn count_tip(at: &str, n: &str) -> String {
    match at {
        "dis" => format!("-n {n}: {n} instructions (--count counts rows)"),
        "mem read" => format!("-n {n} with --as: {n} values; SIZE: bytes (--count counts rows)"),
        _ => format!("--limit {n}: {n} rows (--count counts them)"),
    }
}

/// `cmd` matches text in any case (an argument's help says so).
pub(super) fn ignores_case(cmd: &clap::Command) -> bool {
    cmd.get_arguments().any(|a| {
        a.get_help()
            .is_some_and(|h| h.to_string().contains("any case"))
    })
}

/// An unknown flag: clap's tip (pass it after `--`, or a similar flag)
/// fits few commands; say what the command takes instead.
pub(super) fn flag_tip(mut e: clap::Error, argv: &[std::ffi::OsString]) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::UnknownArgument {
        return e;
    }
    let Some(ContextValue::String(flag)) = e.get(ContextKind::InvalidArg).cloned() else {
        return e;
    };
    let flag = flag.split('=').next().unwrap_or_default().to_string();
    let root = command();
    let (path, cmd) = command_at(&root, argv);
    let at = path.join(" ");
    // `dis ADDR --count 30`: --count is the global flag, 30 the stray word
    let after_count = flag.parse::<u64>().is_ok()
        && argv
            .windows(2)
            .any(|w| w[0] == "--count" && w[1].to_string_lossy() == flag);
    let tip = if after_count {
        Some(count_tip(&at, &flag))
    } else if let Some(line) = verb_for_flag(cmd, &path, &flag, argv) {
        Some(line)
    } else if at == "dis" && !flag.starts_with('-') {
        // `dis ADDR 30`, `dis ADDR END`: dis takes one address
        Some(if flag.parse::<u64>().is_ok() {
            format!("-n {flag}: {flag} instructions from ADDR; --end ADDR: up to an address")
        } else {
            format!(
                "--end {}: up to it; -n N: N instructions from ADDR",
                shell_word(&flag)
            )
        })
    } else if at == "diff prog"
        && !flag.starts_with('-')
        && !argv.iter().any(|a| a.to_string_lossy().starts_with("--vs"))
    {
        // the other side is an option's value
        Some(format!(
            "--vs {}: --vs names the other side",
            shell_word(&flag)
        ))
    } else if !flag.starts_with('-') && cmd.get_positionals().next().is_none() && !at.is_empty() {
        // `close ga`: a database named where the command takes none
        Some(format!(
            "rda -d {} {at}: -d names the database (`rda ls` lists them)",
            shell_word(&flag)
        ))
    } else {
        FLAG_TIPS
            .iter()
            .find(|(c, f, _)| *c == at && *f == flag)
            .map(|(_, _, t)| (*t).to_string())
    };
    let tip = match tip {
        Some(t) => {
            e.remove(ContextKind::SuggestedArg);
            t
        }
        None if e.get(ContextKind::SuggestedArg).is_some() => return e,
        None if flag == "--offset"
            && cmd.get_arguments().any(|a| a.get_long() == Some("limit")) =>
        {
            "--limit 0: every row".into()
        }
        None => format!("`rda {at} --help` lists what {at} takes"),
    };
    e.insert(
        ContextKind::Suggested,
        ContextValue::StyledStrs(vec![tip.into()]),
    );
    e
}

/// Words other tools use for a verb: a group's `get` (else `ls`) for
/// one of them, its `ls` for a search (`fn show F`: `fn get F`; `sym find
/// X`: `sym ls X`).
const ONE: &[&str] = &["show", "info", "describe", "view", "print", "cat"];

const MANY: &[&str] = &["find", "search", "list", "grep", "lookup", "query"];

/// Other tools' commands, and rda's for them: (group, word, instead;
/// `""` the top level). The rest of the line follows each.
pub(super) const ELSEWHERE: &[(&str, &str, &[&str])] = &[
    ("", "search", &["find str", "find c", "fn ls"]),
    ("", "grep", &["find str", "find c", "fn ls"]),
    ("", "strings", &["str ls"]),
    ("", "list", &["ls", "fn ls"]),
    ("", "func", &["fn"]),
    ("", "function", &["fn"]),
    ("", "functions", &["fn ls"]),
    ("", "symbol", &["sym"]),
    ("", "symbols", &["sym ls"]),
    ("", "xrefs", &["xref"]),
    ("", "refs", &["xref"]),
    ("", "callers", &["cg callers"]),
    ("", "callees", &["cg callees"]),
    ("", "decompile", &["dec"]),
    ("", "decomp", &["dec"]),
    ("", "disasm", &["dis"]),
    ("", "disassemble", &["dis"]),
    ("", "read", &["mem read"]),
    ("", "x", &["mem read"]),
    ("", "segments", &["mem map"]),
    ("", "ps", &["status"]),
    ("fn", "make", &["fn create"]),
    ("fn", "add", &["fn create"]),
    ("fn", "new", &["fn create"]),
    ("fn", "define", &["fn create"]),
    ("sym", "get", &["addr"]),
    ("cfg", "show", &["cfg ls"]),
    ("find", "sym", &["sym ls"]),
    ("find", "symbol", &["sym ls"]),
    ("find", "fn", &["fn ls"]),
    ("find", "func", &["fn ls"]),
    ("find", "name", &["fn ls", "sym ls"]),
    ("find", "string", &["find str"]),
    ("find", "strings", &["find str"]),
    ("find", "imm", &["find const"]),
    ("find", "immediate", &["find const"]),
    ("find", "ins", &["find insn"]),
    ("find", "asm", &["find insn"]),
    ("find", "xref", &["xref to"]),
    ("mem", "dump", &["mem read"]),
    ("mem", "ls", &["mem map"]),
    ("mem", "list", &["mem map"]),
    ("str", "xref", &["xref to"]),
];

/// A group's verbs for a word none of its subcommands is: the word is
/// what they take (`xref ADDR`: `xref to ADDR`; `cg F`: either way).
fn verbs(cmd: &clap::Command) -> Vec<&'static str> {
    if cmd.find_subcommand("callers").is_some() {
        return vec!["callers", "callees"];
    }
    ["get", "ls", "to", "read"]
        .into_iter()
        .filter(|v| cmd.find_subcommand(v).is_some())
        .take(1)
        .collect()
}

/// The command lines `words` (after `rda`) were for: a group given its
/// verb where the next word is none of its subcommands, `cg`'s chosen by
/// a `--callers` or `--callees` the line has.
fn meant(root: &clap::Command, words: &[String]) -> Vec<String> {
    let mut cmd = root;
    let mut k = 0;
    while let Some(sub) = words.get(k).and_then(|w| cmd.find_subcommand(w)) {
        cmd = sub;
        k += 1;
    }
    let line = |w: &[String]| {
        let mut s = "rda".to_string();
        for x in w {
            s.push(' ');
            s.push_str(&shell_word(x));
        }
        s
    };
    if !cmd.has_subcommands() || k == 0 {
        return vec![line(words)];
    }
    let group = words[..k].join(" ");
    let word = words.get(k).map(String::as_str);
    if let Some((_, _, instead)) = ELSEWHERE
        .iter()
        .find(|(g, w, _)| *g == group && Some(*w) == word)
    {
        // another tool's verb after another tool's group: `func make ADDR`
        return instead
            .iter()
            .map(|i| {
                let mut w: Vec<String> = i.split(' ').map(str::to_string).collect();
                w.extend(words[k + 1..].iter().cloned());
                line(&w)
            })
            .collect();
    }
    let mut vs = verbs(cmd);
    let flag = |v: &str| format!("--{v}");
    if let Some(v) = vs.iter().find(|v| words[k..].contains(&flag(v))) {
        vs = vec![*v];
    }
    vs.into_iter()
        .map(|v| {
            let mut w = words[..k].to_vec();
            w.push(v.to_string());
            w.extend(words[k..].iter().filter(|x| **x != flag(v)).cloned());
            line(&w)
        })
        .collect()
}

/// An unknown subcommand: rda's command for another tool's word (`rda
/// search X`: `rda find str X`, …), with the rest of the line. Under a
/// group, the error names the group's subcommands (`rda mem has: map,
/// read`), saving a `--help`, and, when the word is like none of them,
/// takes it for what the group's verb takes (`rda fn get main`, `rda str
/// ls fence`).
pub(super) fn name_subcommands(mut e: clap::Error, argv: &[std::ffi::OsString]) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::InvalidSubcommand {
        return e;
    }
    let root = command();
    let words: Vec<String> = argv
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let (mut cmd, mut path, mut unknown) = (&root, Vec::new(), None);
    // the options before the word, kept in the tips (`-d DB`)
    let mut opts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let a = &words[i];
        i += 1;
        if a.starts_with('-') {
            opts.push(a.clone());
            if takes_next(&root, cmd, a) && i < words.len() {
                opts.push(words[i].clone());
                i += 1;
            }
            continue;
        }
        let Some(sub) = cmd.find_subcommand(a) else {
            unknown = Some(i - 1);
            break;
        };
        path.push(sub.get_name());
        cmd = sub;
    }
    let group = path.join(" ");
    let mut tips: Vec<clap::builder::StyledStr> = Vec::new();
    if let Some(u) = unknown {
        let (word, rest) = (words[u].as_str(), &words[u + 1..]);
        let has = |v: &str| cmd.find_subcommand(v).is_some();
        let generic = if path.is_empty() {
            None
        } else if ONE.contains(&word) {
            ["get", "ls"].into_iter().find(|v| has(v))
        } else if MANY.contains(&word) && has("ls") {
            Some("ls")
        } else {
            None
        };
        let instead: Vec<String> =
            match ELSEWHERE.iter().find(|(g, w, _)| *g == group && *w == word) {
                // `ls` takes no pattern, and alone it is the plain reading
                Some(_) if group.is_empty() && word == "list" && rest.is_empty() => {
                    vec!["ls".to_string()]
                }
                Some((_, _, i)) => i.iter().map(|s| (*s).to_string()).collect(),
                None => generic
                    .map(|v| format!("{group} {v}"))
                    .into_iter()
                    .collect(),
            };
        let similar = e.get(ContextKind::SuggestedSubcommand).is_some();
        if !instead.is_empty() {
            e.remove(ContextKind::SuggestedSubcommand);
            for i in instead {
                let mut w: Vec<String> = i.split(' ').map(str::to_string).collect();
                w.extend(rest.iter().cloned());
                tips.extend(meant(&root, &w).into_iter().map(Into::into));
            }
        } else if !similar && !path.is_empty() {
            let mut w: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            w.extend(words[u..].iter().cloned());
            if group == "find" {
                // `find WORD`: a name, or a text
                let of = |c: &&str| format!("rda {c} {}", shell_word(word));
                tips.extend(
                    ["fn ls", "sym ls", "find str"]
                        .iter()
                        .map(of)
                        .map(Into::into),
                );
            } else if !verbs(cmd).is_empty() {
                // what the verb takes: `patch ls` takes no name
                let runs = |t: &String| {
                    let words = crate::cmds::tools::split(t).unwrap_or_default();
                    as_given(words.into_iter().map(Into::into).collect()).is_ok()
                };
                tips.extend(meant(&root, &w).into_iter().filter(runs).map(Into::into));
            }
        }
    }
    let mut tips: Vec<clap::builder::StyledStr> = tips
        .into_iter()
        .map(|t| with_options(&t.to_string(), &opts).into())
        .collect();
    if path.is_empty() {
        if tips.is_empty() {
            return e; // the top level: `rda --help` is the menu
        }
    } else {
        let names: Vec<&str> = cmd
            .get_subcommands()
            .filter(|c| !c.is_hide_set())
            .map(clap::Command::get_name)
            .collect();
        tips.push(format!("rda {group} has: {}", names.join(", ")).into());
    }
    e.insert(ContextKind::Suggested, ContextValue::StyledStrs(tips));
    e
}

/// A tip's command line with the options typed before the subcommand
/// (`rda -d DB …`): followed as printed, it reaches the same database.
fn with_options(tip: &str, opts: &[String]) -> String {
    match tip.strip_prefix("rda ") {
        Some(rest) if !opts.is_empty() => {
            let opts: Vec<String> = opts.iter().map(|o| shell_word(o)).collect();
            format!("rda {} {rest}", opts.join(" "))
        }
        _ => tip.to_string(),
    }
}

/// A group given a flag named as its verb, or one its `ls` takes (`xref
/// --to X`, `cg --callers F`, `fn -f EXPR`): the line with the verb.
fn verb_for_flag(
    cmd: &clap::Command,
    path: &[&str],
    flag: &str,
    argv: &[std::ffi::OsString],
) -> Option<String> {
    if !cmd.has_subcommands() {
        return None;
    }
    let long = flag.strip_prefix("--");
    let (verb, drop) = match long.and_then(|l| cmd.find_subcommand(l)) {
        Some(sub) => (sub.get_name(), true),
        None => {
            let ls = cmd.find_subcommand("ls")?;
            let named = |a: &clap::Arg| match long {
                Some(l) => a.get_long() == Some(l),
                None => flag.len() == 2 && a.get_short() == flag.chars().nth(1),
            };
            if !ls.get_arguments().any(named) {
                return None;
            }
            ("ls", false)
        }
    };
    let words: Vec<String> = argv
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // the verb goes after the group's last word
    let (mut at, mut p) = (0, 0);
    for (i, w) in words.iter().enumerate() {
        if p < path.len() && w == path[p] {
            p += 1;
            at = i + 1;
        }
    }
    let mut out: Vec<String> = words[..at].to_vec();
    out.push(verb.to_string());
    out.extend(
        words[at..]
            .iter()
            .filter(|w| !(drop && w.as_str() == flag))
            .cloned(),
    );
    let mut line = "rda".to_string();
    for w in &out {
        line.push(' ');
        line.push_str(&shell_word(w));
    }
    Some(line)
}
