//! Parsing argv: values clap would read as flags (`-[Cls sel:]`), other
//! tools' flags rda can take (`-i`, `dis --count N`), and the tips under
//! an error (what a command takes, rda's command for another tool's word).

use clap::FromArgMatches;

use super::{Cli, command};
use crate::session::shell_word;

#[must_use]
pub fn parse() -> Cli {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    try_parse_from(&argv).unwrap_or_else(|e| e.exit())
}

/// Parse `argv` (`argv[0]` is the program name).
pub fn try_parse_from<I, T>(argv: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let argv: Vec<std::ffi::OsString> = argv.into_iter().map(Into::into).collect();
    as_given(argv.clone()).or_else(|e| match read_meant(&e) {
        Some(line) => {
            let cli = as_given(words_of(&line)).map_err(|_| e)?;
            let words: Vec<String> = argv
                .iter()
                .skip(1)
                .map(|a| shell_word(&a.to_string_lossy()))
                .collect();
            crate::session::note(cli.quiet, &format!("rda {}: ran {line}", words.join(" ")));
            Ok(cli)
        }
        None => Err(e),
    })
}

/// The command line an unknown subcommand's error has a tip for, when
/// there is one and it only reads (`rda decompile F`: `rda dec F`): run
/// it. One that writes, or a choice of several, stays an error.
fn read_meant(e: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::InvalidSubcommand {
        return None;
    }
    let Some(ContextValue::StyledStrs(tips)) = e.get(ContextKind::Suggested) else {
        return None;
    };
    let mut lines = tips
        .iter()
        .map(ToString::to_string)
        .filter(|t| t.starts_with("rda ") && !t.contains(" has: "));
    let line = lines.next().filter(|_| lines.next().is_none())?;
    let root = command();
    let (path, _) = command_at(&root, &words_of(&line));
    let reads = match path[..] {
        [
            "dec" | "dis" | "find" | "ls" | "status" | "info" | "addr",
            ..,
        ] => true,
        [_, verb] => [
            "ls", "get", "to", "from", "callers", "callees", "read", "map",
        ]
        .contains(&verb),
        _ => false,
    };
    reads.then_some(line)
}

/// A tip's command line as its words.
fn words_of(line: &str) -> Vec<std::ffi::OsString> {
    let words = crate::cmds::tools::split(line).unwrap_or_default();
    words.into_iter().map(Into::into).collect()
}

/// `argv` as rda's commands take it, or the error with its tips.
fn as_given(mut argv: Vec<std::ffi::OsString>) -> Result<Cli, clap::Error> {
    let mut m = match command().try_get_matches_from(&argv) {
        Ok(m) => m,
        Err(e) => match (
            case_flag(&e, &argv),
            dis_count(&e, &argv),
            dash_values_last(&argv),
        ) {
            // the size goes last: ADDR may come after the flag
            _ if let Some(i) = size_flag(&e, &argv) => {
                argv.remove(i);
                let size = argv.remove(i);
                if !argv.iter().any(|a| a == "--") {
                    argv.push("--".into());
                }
                argv.push(size);
                command().try_get_matches_from(&argv).map_err(|_| e)
            }
            // grep's -i where every match ignores case already: the same answer
            (Some(i), _, _) => {
                argv.remove(i);
                command().try_get_matches_from(&argv)
            }
            // `dis ADDR --count 40`: other tools' count of instructions, -n here
            (None, Some(i), _) => {
                argv[i] = "-n".into();
                command().try_get_matches_from(&argv).map_err(|_| e)
            }
            // `-[Cls sel:]`, `$((…))`'s `-4398045476728`: clap reads them as flags
            (None, None, Some(again)) => command().try_get_matches_from(&again).map_err(|_| e),
            (None, None, None) => Err(e),
        }
        .map_err(|e| name_subcommands(e, &argv))
        .map_err(|e| flag_tip(e, &argv))?,
    };
    Cli::from_arg_matches_mut(&mut m)
}

/// A value that starts with `-` but is no flag: an Objective-C instance
/// method's name, alone or with an offset (`-[Cls sel:]`,
/// `-[Cls sel:]+0x10`: no flag has a space and a `]`), an address a
/// shell's `$((…))` printed as a negative number (past 2^63:
/// `-4398045476728`), or a negative number in hex (`-0x12345`; no flag is
/// a digit).
fn is_dash_value(a: &str) -> bool {
    let hex = |h: &str| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit());
    (a.starts_with("-[") && a.contains(' ') && a.contains(']'))
        || (a.len() > 6 && a.starts_with('-') && a[1..].bytes().all(|b| b.is_ascii_digit()))
        || a.strip_prefix("-0x").is_some_and(hex)
}

/// `argv` with a value starting with `-` (`is_dash_value`) where clap takes it
/// as a value: the options first (one taking the name as its value joined
/// to it, `--at=-[Cls sel:]`), then `--` and the positional values in their
/// order. None when no word is such a value, or `--` ends the options.
fn dash_values_last(argv: &[std::ffi::OsString]) -> Option<Vec<std::ffi::OsString>> {
    let words: Vec<String> = argv
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if !words.iter().skip(1).any(|a| is_dash_value(a)) || words.iter().any(|a| a == "--") {
        return None;
    }
    let root = command();
    let mut cmd = &root;
    let (mut head, mut opts, mut values) = (vec![words[0].clone()], Vec::new(), Vec::new());
    let mut it = words.iter().skip(1).peekable();
    while let Some(a) = it.next() {
        if a.starts_with('-') && a.len() > 1 && !is_dash_value(a) {
            let flag = a.split('=').next().unwrap_or_default();
            match it.next_if(|_| takes_next(&root, cmd, a)) {
                Some(v) if is_dash_value(v) && flag.starts_with("--") => {
                    opts.push(format!("{flag}={v}"));
                }
                Some(v) => opts.extend([a.clone(), v.clone()]),
                None => opts.push(a.clone()),
            }
        } else if let Some(sub) = values.is_empty().then(|| cmd.find_subcommand(a)).flatten() {
            head.push(a.clone());
            cmd = sub;
        } else {
            values.push(a.clone());
        }
    }
    head.extend(opts);
    head.push("--".into());
    head.extend(values);
    Some(head.into_iter().map(Into::into).collect())
}

/// Where in `argv` an unknown `-i` or `--ignore-case` is, on a command
/// whose matching ignores case (its help says so).
fn case_flag(e: &clap::Error, argv: &[std::ffi::OsString]) -> Option<usize> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::UnknownArgument {
        return None;
    }
    let Some(ContextValue::String(flag)) = e.get(ContextKind::InvalidArg) else {
        return None;
    };
    if flag != "-i" && flag != "--ignore-case" {
        return None;
    }
    let root = command();
    let (_, cmd) = command_at(&root, argv);
    if !ignores_case(cmd) {
        return None;
    }
    argv.iter().position(|a| a == flag.as_str())
}

/// Where in `argv` a `--count` taking a number is, on `dis`: the
/// instructions to print (it takes one address, so the number is no
/// second one).
fn dis_count(e: &clap::Error, argv: &[std::ffi::OsString]) -> Option<usize> {
    if e.kind() != clap::error::ErrorKind::UnknownArgument
        || command_at(&command(), argv).0 != ["dis"]
    {
        return None;
    }
    argv.windows(2)
        .position(|w| w[0] == "--count" && w[1].to_string_lossy().parse::<u64>().is_ok())
}

/// Where in `argv` a `--size` or `--len` before a number is, on `mem
/// read`: SIZE is positional, and the number is it. So is `-n`'s, which
/// counts values, without the `--as TYPE` that says which.
fn size_flag(e: &clap::Error, argv: &[std::ffi::OsString]) -> Option<usize> {
    use clap::error::ErrorKind::{MissingRequiredArgument, UnknownArgument, ValueValidation};
    let count = !argv.iter().any(|a| a.to_string_lossy().starts_with("--as"));
    if !(e.kind() == UnknownArgument
        || count && matches!(e.kind(), MissingRequiredArgument | ValueValidation))
        || command_at(&command(), argv).0 != ["mem", "read"]
    {
        return None;
    }
    argv.windows(2).position(|w| {
        (w[0] == "--size" || w[0] == "--len" || count && w[0] == "-n")
            && w[1]
                .to_string_lossy()
                .starts_with(|c: char| c.is_ascii_digit())
    })
}

/// `a` is an option of `cmd` (or of all of them) whose value is the next
/// word (`-d DB`).
fn takes_next(root: &clap::Command, cmd: &clap::Command, a: &str) -> bool {
    let named = |x: &&clap::Arg| match a.strip_prefix("--") {
        Some(long) => x.get_long() == Some(long),
        None => a.len() == 2 && x.get_short() == a.chars().nth(1),
    };
    cmd.get_arguments()
        .chain(root.get_arguments())
        .find(named)
        .is_some_and(|x| x.get_action().takes_values())
}

/// The subcommand `argv` names, and its path (`["find", "str"]`).
fn command_at<'a>(
    root: &'a clap::Command,
    argv: &[std::ffi::OsString],
) -> (Vec<&'a str>, &'a clap::Command) {
    let (path, cmd) = words_at(root, argv);
    (path.into_iter().map(|p| p.1).collect(), cmd)
}

/// The subcommand `argv` names, and its path, each word with its place in
/// `argv`: the words before the first that is neither one nor an option.
fn words_at<'a>(
    root: &'a clap::Command,
    argv: &[std::ffi::OsString],
) -> (Vec<(usize, &'a str)>, &'a clap::Command) {
    let mut path = Vec::new();
    let mut cmd = root;
    let mut words = argv.iter().map(|a| a.to_string_lossy()).enumerate().skip(1);
    while let Some((i, a)) = words.next() {
        if a.starts_with('-') {
            if takes_next(root, cmd, &a) {
                words.next(); // a database may be named as a command is
            }
        } else if let Some(sub) = cmd.find_subcommand(a.as_ref()) {
            path.push((i, sub.get_name()));
            cmd = sub;
        } else {
            break;
        }
    }
    (path, cmd)
}

/// Flags people reach for that a command doesn't take: (command, flag,
/// what to do instead).
const FLAG_TIPS: &[(&str, &str, &str)] = &[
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
fn ignores_case(cmd: &clap::Command) -> bool {
    cmd.get_arguments().any(|a| {
        a.get_help()
            .is_some_and(|h| h.to_string().contains("any case"))
    })
}

/// An unknown flag: clap's tip (pass it after `--`, or a similar flag)
/// fits few commands; say what the command takes instead.
fn flag_tip(mut e: clap::Error, argv: &[std::ffi::OsString]) -> clap::Error {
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
const ELSEWHERE: &[(&str, &str, &[&str])] = &[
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
fn name_subcommands(mut e: clap::Error, argv: &[std::ffi::OsString]) -> clap::Error {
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
            if !verbs(cmd).is_empty() {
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

/// `rda` and the words of `line`, split as `rda batch` splits it.
#[cfg(test)]
pub(crate) fn argv(line: &str) -> Vec<std::ffi::OsString> {
    let words = crate::cmds::tools::split(line).unwrap();
    std::iter::once("rda".into())
        .chain(words.into_iter().map(Into::into))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Commands, FindCmd, MemCmd, SymCmd};

    #[test]
    fn objc_method_names() {
        // an instance method's name starts with -: a value wherever it is
        let dec = |a: &[&str]| match try_parse_from(a).unwrap().command {
            Commands::Dec(d) => (d.targets, d.lines, d.at),
            c => panic!("{c:?}"),
        };
        let m = "-[Cls save:]";
        assert_eq!(dec(&["rda", "dec", m]).0, [m]);
        assert_eq!(
            dec(&["rda", "dec", "F", m, "--lines", "1:3"]),
            (vec!["F".into(), m.into()], Some("1:3".into()), None)
        );
        assert_eq!(
            dec(&["rda", "-d", "x", "dec", "--at", "-[Cls save:]+0x10"]).2,
            Some("-[Cls save:]+0x10".into())
        );
        let c = try_parse_from(["rda", "sym", "rename", m, "-[Cls keep:]"]).unwrap();
        match c.command {
            Commands::Sym(SymCmd::Rename { target, name, .. }) => {
                assert_eq!((target.as_str(), name.as_str()), (m, "-[Cls keep:]"));
            }
            c => panic!("{c:?}"),
        }
        // a flag the command doesn't take fails
        assert!(try_parse_from(["rda", "dec", m, "--bogus"]).is_err());
    }

    #[test]
    fn shell_arithmetic_addresses() {
        // `$((0xfffffc0000100888 + 8))`: a shell prints an address past
        // 2^63 as a negative number; a value, not flags
        let neg = "-4398045476720";
        match try_parse_from(["rda", "-d", "x", "dis", neg, "-n", "8"])
            .unwrap()
            .command
        {
            Commands::Dis(d) => assert_eq!((d.target.as_str(), d.num), (neg, Some(8))),
            c => panic!("{c:?}"),
        }
        match try_parse_from(["rda", "mem", "read", neg, "16", "--as", "ptr"])
            .unwrap()
            .command
        {
            Commands::Mem(MemCmd::Read { target, size, .. }) => {
                assert_eq!((target.as_str(), size), (neg, Some(16)));
            }
            c => panic!("{c:?}"),
        }
        // a short one stays what clap makes of it
        assert!(try_parse_from(["rda", "dis", "-4"]).is_err());
        // a negative number in hex, and a case's
        for (v, given) in [("-0x12345", "-0x12345"), ("-8", "-8")] {
            match try_parse_from(["rda", "find", "const", v, "--limit", "3"])
                .unwrap()
                .command
            {
                Commands::Find(FindCmd::Const { value, .. }) => assert_eq!(value, given),
                c => panic!("{c:?}"),
            }
            match try_parse_from(["rda", "dec", "F", "--case", v])
                .unwrap()
                .command
            {
                Commands::Dec(d) => assert_eq!(d.case.as_deref(), Some(given)),
                c => panic!("{c:?}"),
            }
        }
    }

    #[test]
    fn another_tools_word_for_a_read_runs_it() {
        for (line, runs) in [
            ("decompile main", "dec main"),
            ("-d x disasm main -n 8", "-d x dis main -n 8"),
            ("fn list foo", "fn ls foo"),
            ("find fn foo", "fn ls foo"),
            ("class show X", "class get X"),
            ("fn get_ main", ""),
            ("mem read 0x10 --size 4", "mem read 0x10 4"),
            ("mem read --size 4 0x10", "mem read 0x10 4"),
            (
                "mem read --len 0x4 -d x 0x10 --file-bytes",
                "mem read 0x10 0x4 -d x --file-bytes",
            ),
            ("mem read --size 4 0x10 8", ""),
            // a write, or one of several: said, not run
            ("fn make 0x10", ""),
            // a database named as a command is
            ("-d ls func rm main", ""),
            ("-d find symbol rename a b", ""),
            ("-d ls decompile main", "-d ls dec main"),
            ("search foo", ""),
            ("list", "ls"),
            ("-d x list", "-d x ls"),
            ("list foo", ""),
            ("sym get main --fields kind", "addr main --fields kind"),
            ("cfg show", "cfg ls"),
            ("diff prog", ""),
        ] {
            let got = try_parse_from(argv(line));
            if runs.is_empty() {
                assert!(got.is_err(), "{line}");
            } else {
                let want = as_given(argv(runs)).unwrap();
                assert_eq!(format!("{:?}", got.unwrap()), format!("{want:?}"), "{line}");
            }
        }
    }

    #[test]
    fn parse_errors_say_what_was_meant() {
        // (the command line, what its error says, what it doesn't)
        for (line, has, not) in [
            ("diff prog old", "tip: --vs old: --vs names", Some("-d old")),
            ("dec main --all", "--raw", None),
            (
                "mem read main 8 --file",
                "--file-bytes",
                Some("similar argument"),
            ),
            ("mem dump", "rda mem has: map, read", None),
            ("-d x fn main", "rda -d x fn get main", None),
            (
                "--timeout 9 -d 'a b' decompile f",
                "rda --timeout 9 -d 'a b' dec f",
                None,
            ),
            // a group without get: the word is a pattern
            ("str fence", "rda str ls fence", None),
            // xref's: an address
            (
                "xref 0xfffffe0007066baf",
                "rda xref to 0xfffffe0007066baf",
                None,
            ),
            ("xref form main", "'from'", Some("xref to")),
            ("fn rm main --bogus", "rda fn rm --help", None),
            // a number after --count: what the number was for (dis's
            // instructions are read so, unless -n says it too)
            ("dis main -n 5 --count 30", "-n 30: 30 instructions", None),
            ("xref to main --count 5", "--limit 5", None),
            // a tip of rda's replaces clap's similar flag
            (
                "dis main --lines 5",
                "-n N: N instructions",
                Some("--limit"),
            ),
            ("fn ls --grep x", "or a regular expression: no flag", None),
            // another tool's word for a verb: the group's, the rest kept
            (
                "fn show main --fields name",
                "rda fn get main --fields name",
                Some("get show"),
            ),
            ("fn info 'a b'", "rda fn get 'a b'", None),
            ("sym find foo", "rda sym ls foo", Some("addr")),
            ("fn list", "rda fn ls", Some("similar")),
            (
                "cg 0x10",
                "rda cg callers 0x10\n  tip: rda cg callees 0x10",
                None,
            ),
            (
                "cg main --callees",
                "rda cg callees main",
                Some("cg callers"),
            ),
            ("mem 0xfff -n 0x80", "rda mem read 0xfff -n 0x80", None),
            ("mem ls", "rda mem map", None),
            // `patch ls` and `cmt ls` don't take that: no command that fails
            ("patch main 90", "rda patch has: ", Some("patch ls main")),
            ("cmt main x", "rda cmt has: ", Some("cmt ls main")),
            // a group's verb as a flag; a flag its ls takes
            ("-d x xref --to 0x10", "rda -d x xref to 0x10", None),
            ("cg --callees main", "rda cg callees main", None),
            ("fn -f 'size > 9'", "rda fn ls -f 'size > 9'", None),
            ("find sym enable", "rda sym ls enable", None),
            ("str xref 0x10", "rda xref to 0x10", None),
            // another tool's command: rda's
            (
                "search foo",
                "rda find str foo\n  tip: rda find c foo\n  tip: rda fn ls foo",
                Some("patch"),
            ),
            ("grep -d x 'a|b'", "rda find str -d x 'a|b'", None),
            ("strings", "rda str ls", None),
            ("list foo", "rda ls foo\n  tip: rda fn ls foo", Some("dis")),
            ("func 0x15A664", "rda fn get 0x15A664", None),
            ("func make 0x10", "rda fn create 0x10", Some("fn get")),
            ("fn make 0x10", "rda fn create 0x10", Some("fn get")),
            ("fn add 0x10", "rda fn create 0x10", None),
            ("xrefs to 0x21", "rda xref to 0x21", Some("to to")),
            ("xrefs 0x21", "rda xref to 0x21", None),
            ("decompile 0x10", "rda dec 0x10", Some("similar")),
            // gdb's examine
            ("x 0x10 0x60", "rda mem read 0x10 0x60", Some("xref")),
            // dis takes one address
            ("dis main 30", "-n 30: 30 instructions from ADDR", None),
            ("dis 0x10 0x20", "--end 0x20: up to it", None),
            ("mem read 0x10 --len=16", "SIZE is positional", None),
            ("py -c 'x = 1'", "rda py 'CODE'", None),
            (
                "dis 0x10 --from 0x10 --to 0x20",
                "rda dis ADDR --end ADDR",
                Some("--format"),
            ),
        ] {
            let e = as_given(argv(line)).unwrap_err().to_string();
            assert!(
                e.contains(has) && not.is_none_or(|n| !e.contains(n)),
                "{line}: {e}"
            );
        }
        // every tip is for a command rda has, and a flag it lacks
        for (c, f, _) in FLAG_TIPS {
            let mut cmd = command();
            for w in c.split(' ') {
                cmd = cmd.find_subcommand(w).cloned().unwrap();
            }
            assert!(
                !cmd.get_arguments().any(|a| {
                    a.get_long().is_some_and(|l| format!("--{l}") == *f)
                        || a.get_short().is_some_and(|s| format!("-{s}") == *f)
                }),
                "{c} takes {f}"
            );
        }
        // every other tool's word is none of the group's, and names rda's commands
        let root = command();
        let walk = |path: &str| {
            let mut c = &root;
            for w in path.split(' ').filter(|w| !w.is_empty()) {
                c = c
                    .find_subcommand(w)
                    .unwrap_or_else(|| panic!("{path}: no {w}"));
            }
            c
        };
        for (g, w, instead) in ELSEWHERE {
            assert!(walk(g).find_subcommand(w).is_none(), "{g} {w} is a command");
            for i in *instead {
                walk(i);
            }
        }
        assert!(
            try_parse_from(argv("open x --no-alias --name y")).is_err(),
            "--no-alias records no alias, --name's either"
        );
        let c = try_parse_from(argv("fn ls -d kext -o json")).unwrap();
        assert!(
            c.db.as_deref() == Some("kext") && c.format.is_some(),
            "globals after the command"
        );
    }

    #[test]
    fn case_flag_where_matching_ignores_case() {
        // grep's -i: nothing to change where every match ignores case
        for line in [
            "find str -i timeout",
            "fn ls -i tvm",
            "sym ls occupan --ignore-case",
            "find insn -i 'msr '",
            "dec main --grep x -i",
        ] {
            assert!(try_parse_from(argv(line)).is_ok(), "{line}");
        }
        let Commands::Find(FindCmd::Str { text, .. }) =
            try_parse_from(argv("find str -i odts")).unwrap().command
        else {
            panic!("not find str");
        };
        assert_eq!(text, "odts");
        // elsewhere it is unknown
        let e = try_parse_from(argv("xref to main -i"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("unexpected argument '-i'"), "{e}");
        // dis's --count N: N instructions; --count alone counts the rows
        for (line, n, count) in [
            ("dis 0x4df00 --count 40", Some(40), false),
            ("-d fw dis --count 16 0x4df00", Some(16), false),
            ("dis main --count", None, true),
        ] {
            let Commands::Dis(d) = try_parse_from(argv(line)).unwrap().command else {
                panic!("not dis: {line}");
            };
            assert_eq!((d.num, d.q.count), (n, count), "{line}");
        }
    }

    #[test]
    fn a_database_named_where_none_is_taken() {
        // a name `rda ls` printed: -d names it
        for (line, tip) in [
            ("close fw", "rda -d fw close: -d names the database"),
            ("save fw", "rda -d fw save: -d names the database"),
        ] {
            let e = try_parse_from(argv(line)).unwrap_err().to_string();
            assert!(e.contains(tip), "{line}: {e}");
        }
        let e = try_parse_from(["rda", "close", "my fw"]).unwrap_err();
        assert!(e.to_string().contains("rda -d 'my fw' close:"), "{e}");
        // a command taking a word of its own keeps clap's message
        let e = try_parse_from(argv("dis main 30")).unwrap_err().to_string();
        assert!(!e.contains("-d names"), "{e}");
    }
}
