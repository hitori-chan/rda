//! Parsing argv: values clap would read as flags (`-[Cls sel:]`), other
//! tools' flags rda can take (`-i`, `dis --count N`), and the tips under
//! an error (what a command takes, rda's command for another tool's word).

mod tips;

use clap::FromArgMatches;

use super::{Cli, command};
use crate::say::shell_word;

use tips::{flag_tip, ignores_case, name_subcommands};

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
            let cli = as_given(words_of(&line)).map_err(|m| match m.kind() {
                clap::error::ErrorKind::DisplayHelp => m, // `fn list --help`: what it takes
                _ => e,
            })?;
            let words: Vec<String> = argv
                .iter()
                .skip(1)
                .map(|a| shell_word(&a.to_string_lossy()))
                .collect();
            crate::say::note(cli.quiet, &format!("rda {}: ran {line}", words.join(" ")));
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

/// `rda` and the words of `line`, split as `rda batch` splits it.
#[cfg(test)]
pub(crate) fn argv(line: &str) -> Vec<std::ffi::OsString> {
    let words = crate::cmds::tools::split(line).unwrap();
    std::iter::once("rda".into())
        .chain(words.into_iter().map(Into::into))
        .collect()
}

#[cfg(test)]
mod tests;
