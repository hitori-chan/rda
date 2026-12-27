use super::tips::{ELSEWHERE, FLAG_TIPS};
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
        ("find imm 0x10", "find const 0x10"),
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
    let help = try_parse_from(argv("fn list --help")).unwrap_err();
    assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
    assert!(help.to_string().contains("rda fn ls"), "{help}");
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
        (
            "-d x find enable",
            "rda -d x fn ls enable\n  tip: rda -d x sym ls enable\n  tip: rda -d x find str enable",
            None,
        ),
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
