//! Where functions start and end, and what is none.

use super::*;

/// An import has no code to say that it returns: `abort` keeps the mark that
/// it never does, and gets back one an older rda took away.
#[test]
fn an_import_keeps_its_mark() {
    let e = Env::new(&["ends"]);
    e.ok("open ends");
    let pass = "import ida_funcs, ida_name; a = ida_name.get_name_ea(0xffffffffffffffff, 'abort')\n\
                was = rda.ida.is_noret(a); ida_funcs.set_func_flag(a, ida_funcs.FUNC_NORET, False)\n\
                had = rda.ida.is_noret(a); rda.recover.noreturn.run()\n[was, had, rda.ida.is_noret(a)]";
    assert_eq!(e.ok(&["py", pass]).trim(), "[true,false,true]");
}

/// The C runtime's `exit`, in the program itself, ends with a `ret` nothing
/// gets to: IDA lists it, and the mark stays, or comes back.
#[test]
fn a_librarys_function_keeps_its_mark() {
    let e = Env::new(&["hello"]);
    e.ok("open hello");
    let pass = "f = ida_name.get_name_ea(0xffffffffffffffff, 'add'); N = ida_funcs.FUNC_NORET; out = []\n\
                for name, lib, was in (('add', False, True), ('leaves', True, True), ('_exit', True, True), ('_exit', True, False)):\n    \
                    ida_name.set_name(f, name); ida_funcs.set_func_flag(f, ida_funcs.FUNC_LIB, lib); ida_funcs.set_func_flag(f, N, was)\n    \
                    rda.recover.noreturn.run(); out.append(rda.ida.is_noret(f))\nout";
    assert_eq!(e.ok(&["py", pass]).trim(), "[false,false,true,true]");
    // whatever a person calls it since
    let renamed = "A = rda.annot; f = ida_name.get_name_ea(0xffffffffffffffff, '_exit'); b = A.baseline()\n\
                   b['names'][f'{f:x}'] = A.crc('_exit'); A.save(b); ida_name.set_name(f, 'leaves')\n\
                   rda.recover.noreturn.run(); rda.ida.is_noret(f)";
    assert_eq!(e.ok(&["py", renamed]).trim(), "true");
}

/// The parts GCC split off functions, which symbols name (`step.cold`), are
/// in their functions, whatever stands in the way (split.c), and a function
/// that is only named so stays one. No C has a call of a part, nor of what
/// lies behind a call that ends a function, and what `step`'s does through
/// a register has an address. A part a person commented on stays as it was,
/// and an address in one is no order to delete its function.
#[test]
fn parts_split_off() {
    let e = Env::new(&["split"]);
    let functions = || col(&e.rows("fn ls"), "address chunks size");
    e.ok("open split --no-recover");
    e.ok("cmt set stop.cold seldom");
    e.ok("open split --recover");
    let mut expected = vec![
        "00400160 - 9",
        "00400169 - 15",
        "00400178 - 7",
        "00400197 - 14", // stop.cold
        "00400250 - 6",
        "00400260 2 102", // step
        "004002b0 - 35",  // stop
        "004002e0 2 129", // both
        "00400350 3 97",  // keyed
        "004003b0 2 63",  // fails
        "004003e0 2 67",  // init, of setup.cold
        "00400410 2 30",  // D1, of D2.cold
        "00400420 - 35",  // cache.cold
        "00400450 - 11",
        "00400460 2 152",
        "004004e0 2 55", // the other step
        "00400500 - 32",
    ];
    assert_eq!(functions(), expected);

    e.ok("close --no-save");
    e.ok("open split --fresh");
    expected.remove(3);
    expected[5] = "004002b0 2 49";
    assert_eq!(functions(), expected);
    let c = e.ok("dec both");
    assert_eq!(c.matches("oops(").count(), 2, "{c}");
    let c = e.ok("dec both fails");
    has(&c, &["= 9;"]);
    lacks(&c, &["cold"]);
    has(&e.ok("dec warm"), &["return cache.cold("]);
    let to = e.rows("xref to recs+0xc");
    assert_eq!(
        col(&to, "from value"),
        ["0040018b 0x7", "00400199 0x3", "004001e3 0x9"]
    );
}

/// `last` ends with a call of what returns elsewhere, and `die` lies right
/// behind: its C has no call of that.
#[test]
fn a_call_that_ends_a_function() {
    let e = Env::new(&["split"]);
    e.ok("open split");
    let c = e.ok("dec last");
    has(&c, &["oops("]);
    lacks(&c, &["die("]);
}

/// Where functions end, which the unwind table says and IDA doesn't know: at
/// a call of an import that never returns (not one with a trap after it, nor
/// one that returns to other code, or by its library's declaration), at
/// a jump to a function only such jumps lead to; and the parts GCC moved out
/// of functions, which are none.
#[test]
fn a_windows_programs_functions() {
    let e = Env::new(&["unwind.dll", "nounwind.dll", "unwind_arm64.dll"]);
    let functions = |db: &str| col(&e.rows(&["-d", db, "fn", "ls"]), "address size");
    e.obj("open unwind.dll --name table");
    let with = [
        "180001000 17", // `pointed`: only a table has its address
        "180001020 63",
        "180001060 18",
        "180001080 32", // `one`, and `finish` right behind it
        "1800010a0 18",
        "1800010c0 37",
        "1800010f0 66",
        "180001140 45",
    ];
    assert_eq!(functions("table"), with);
    // nothing says that `stop` never returns, nor that `trace` does: the C
    // goes on after either
    let c = e.ok("-d table dec 0x180001020");
    has(
        &c,
        &["stop(\"no pointer\");", "stop(\"too far\");", "JUMPOUT"],
    );
    let marks = "[ida_nalt.is_noret(ida_name.get_name_ea(0xffffffffffffffff, n)) for n in ('stop', 'trace')]";
    assert_eq!(e.ok(&["-d", "table", "py", marks]).trim(), "[false,false]");
    // `corner` reads as code, and follows some; a string is one from the middle too
    let at = "at = ida_bytes.get_qword(ida_name.get_name_ea(0xffffffffffffffff, 'corners'))";
    let kept = format!(
        "{at}; ida_bytes.create_strlit(at, 8, 0); [rda.ida.func_start(at), rda.recover.gaps.meant(at + 4, at + 7), ida_bytes.del_items(at, 0, 8)]"
    );
    assert_eq!(
        e.ok(&["-d", "table", "py", &kept]).trim(),
        "[null,true,true]"
    );
    // IDA's analysis after the passes may end a function at a call that never
    // returns: once more to its record's end
    let last = "f = 0x180001060; rda.annot.before_passes(); ida_funcs.set_func_end(f, f + 17); was = rda.ida.func_end(f) - f\n\
                rda.recover.recover({'final': True}); [was, rda.ida.func_end(f) - f]";
    assert_eq!(e.ok(&["-d", "table", "py", last]).trim(), "[17,18]");

    // without a table: `finish` by the jumps of the two that end with it
    e.obj("open nounwind.dll --name none");
    let sizes = ["17", "62", "17", "32", "18", "37", "65", "44"];
    assert_eq!(col(&e.rows("-d none fn ls"), "size"), sizes);

    // ARM64: the linker's jumps after `first`, and the parts they lead to,
    // go to the function that jumps there
    e.obj("open unwind_arm64.dll --name arm");
    assert_eq!(functions("arm"), ["180001000 72", "180001030 48"]);
    for (f, own, other) in [("first", "0x111", "0x222"), ("second", "0x222", "0x111")] {
        let c = e.ok(&["-d", "arm", "dec", f]);
        assert!(c.contains(own) && !c.contains(other), "{f}: {c}");
        assert!(!c.contains("JUMPOUT"), "{f}: {c}");
    }
}

/// A newer rda's passes leave a person's work as it is, though they put
/// the parts of functions where they belong.
#[test]
fn passes_keep_a_persons_functions() {
    let e = Env::new(&["unwind.dll", "unwind_arm64.dll"]);
    e.obj("open unwind.dll --name table");
    e.obj("open unwind_arm64.dll --name arm");
    let functions = |db: &str| col(&e.rows(&["-d", db, "fn", "ls"]), "address size");
    let work = |db: &str| {
        let all = e.ok(&["-d", db, "export"]);
        let lines: Vec<_> = all.lines().filter(|l| !l.starts_with('#')).collect();
        lines.join("\n")
    };
    let upgraded = |db: &str, file: &str| {
        let older = "import importlib; r = importlib.import_module(rda.__name__ + '.recover'); d = r.recorded(); \
                     d['passes'].update(unwind=1, uncalled=0); r._record(d); 1";
        e.ok(&["-d", db, "py", older]);
        e.obj(&["open", file, "--name", db]);
    };
    // an open that ended between the first baseline and the end of its
    // passes' record, which has no functions: none is taken for removed
    let cut = "A = rda.annot; n = rda.ida.functions; was = len(list(n())); A.save({'guessed': []}, A.BEFORE); A.settle()\n\
               [was, len(list(n()))]";
    assert_eq!(e.ok(&["-d", "table", "py", cut]).trim(), "[8,8]");
    // two removed side by side: the parts of theirs between stay as they are
    e.ok("-d arm fn rm 180001000");
    e.ok("-d arm fn rm 180001030");
    let (all, was) = (functions("arm"), work("arm"));
    e.obj("open unwind_arm64.dll --name arm --recover");
    assert_eq!((functions("arm"), work("arm")), (all, was));
    e.ok("-d arm close --no-save");
    e.obj("open unwind_arm64.dll --name arm --fresh");
    // a function removed, and one ended where they said
    e.ok("-d table fn rm 180001000");
    e.ok("-d table fn rm 180001080");
    e.ok("-d table fn create 180001080 --end 18000108f");
    let was = work("table");
    has(
        &was,
        &["fn rm 180001000", "fn create 180001080 --end 18000108f"],
    );
    upgraded("table", "unwind.dll");
    assert_eq!(work("table"), was);
    // a part that is a function, as an older rda or IDA left it, goes back
    // to its own, but for one whose variable has a name, or that has one
    let part = "import ida_auto; A = rda.annot; A.before_passes(); a = 0x180001058\n\
                ida_funcs.remove_func_tail_ea(rda.ida.func_start(a), a); ida_funcs.add_func(a)\n\
                ida_auto.auto_wait(); A.settle(); rda.ida.func_start(a) == a";
    for said in [
        &[][..],
        &["lvar rename 180001058 i count"],
        &["cmt set 180001060 'the sum' --kind dec"],
        &[
            "sym rename 180001058 mine",
            "type apply mine 'int mine(int *a)'",
        ],
    ] {
        assert_eq!(e.ok(&["-d", "arm", "py", part]).trim(), "true");
        for line in said {
            e.ok(&format!("-d arm {line}"));
        }
        let was = work("arm");
        assert_eq!(was.lines().count(), said.len(), "{was}");
        upgraded("arm", "unwind_arm64.dll");
        assert_eq!(work("arm"), was);
        let own = e.rows("-d arm fn ls -f 'address = 0x180001058'").len();
        assert_eq!(own, usize::from(!said.is_empty()), "{said:?}");
        if !said.is_empty() {
            e.ok("-d arm close --no-save");
            e.obj("open unwind_arm64.dll --name arm --fresh");
        }
    }
    // a database IDA's window made has no record of who did what: a function
    // with a name is one's work there
    assert_eq!(e.ok(&["-d", "arm", "py", part]).trim(), "true");
    e.ok(&[
        "-d",
        "arm",
        "py",
        "import ida_loader, ida_netnode; ida_name.set_name(0x180001058, 'cold')\n\
        [ida_netnode.netnode(n).kill() for n in ('$ rda', '$ rda baseline', \"$ rda ida's\")]\n\
        ida_loader.save_database('theirs.i64', 0)",
    ]);
    e.ok("-d arm close --no-save --force");
    e.obj("open theirs.i64 --name theirs");
    has(&e.ok("-d theirs fn get cold"), &["180001058"]);
    // nor on a later open, one after an older rda's too, which kept no list
    for list in ["", "b.pop('theirs'); "] {
        let kept = format!("A = rda.annot; b = A.baseline(); {list}A.save(b); 'late' in b");
        assert_eq!(e.ok(&["-d", "theirs", "py", &kept]).trim(), "true");
        upgraded("theirs", "theirs.i64");
        has(&e.ok("-d theirs fn get cold"), &["180001058"]);
    }
}

/// Reading a caller, IDA makes a function at each call's target: not where a
/// person removed one, whose line export would lose.
#[test]
fn a_read_makes_no_removed_function() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("fn rm mul");
    has(&e.ok("dec compute"), &["mul"]);
    e.fails("fn get mul", 1, &["in no function"]);
    has(&e.ok("export"), &["fn rm 0040114a"]);
    // made again by them, it is there for good
    e.ok("fn create mul");
    e.ok("dec compute");
    assert_eq!(e.obj("fn get mul")["size"], 19);
    assert!(!e.ok("export").contains("fn rm"));
}

/// `split` makes functions IDA ran together again as those they are, but for
/// one a person gave its bounds, whose C has their work.
#[test]
fn split_keeps_a_persons_function() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // `add`, run on into `mul`, which `compute` calls
    e.ok("fn rm 0x40114a");
    e.ok("fn rm 0x401136");
    e.ok("fn create 0x401136 --end 0x40115c");
    let c = e.ok("dec 0x401136 --addr");
    let at = c.lines().find(|l| l.contains("return")).unwrap();
    let at = at
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|w| w.starts_with("4011") || w.starts_with("004011"));
    e.ok(&format!("cmt set {} mine --kind dec", at.unwrap()));
    let was = e.ok("export");
    has(&was, &["--kind dec", "fn create"]);
    e.obj("open --recover");
    let lines = |s: &str| {
        s.lines()
            .filter(|l| !l.starts_with('#'))
            .map(String::from)
            .collect::<Vec<_>>()
    };
    assert_eq!(lines(&e.ok("export")), lines(&was));
}

/// Of a call that says itself where it goes IDA may guess that it goes
/// elsewhere too, as of `call __x86_indirect_thunk_rax` by what `rax` has.
#[test]
fn a_guessed_call_cuts_no_function() {
    let e = Env::new(&["hello"]);
    e.ok("open hello");
    let inside = "import ida_xref, ida_name; I = rda.ida; mul, compute = (ida_name.get_name_ea(I.BADADDR, n) for n in ('mul', 'compute'))\n\
                  call = next(x.frm for x in I.refs_to(mul) if x.type == ida_xref.fl_CN); at = list(I.heads(mul, mul + 19))[2]\n\
                  ida_xref.add_cref(call, at, ida_xref.fl_CN | ida_xref.XREF_USER); n = rda.recover.functions.split()['functions_split']\n\
                  [any(x.frm == call for x in I.refs_to(at)), n, I.func_start(at) == mul]";
    assert_eq!(e.ok(&["py", inside]).trim(), "[true,0,true]");
}

/// joined.c on PowerPC, where a call in an object file says where it goes by
/// its own address: `split` still parts a function that holds another.
#[test]
fn split_on_powerpc() {
    let e = Env::new(&["joined_ppc.o"]);
    e.ok("open joined_ppc.o");
    let joined = "import ida_funcs, ida_auto, ida_name; I = rda.ida; first, second = (ida_name.get_name_ea(I.BADADDR, n) for n in ('first', 'second'))\n\
                  end = I.func_end(second); ida_funcs.del_func(second); ida_funcs.set_func_end(first, end); ida_auto.auto_wait()\n\
                  [I.func_start(second) == first, rda.recover.functions.split()['functions_split'], I.func_start(second) == second]";
    assert_eq!(e.ok(&["py", joined]).trim(), "[true,1,true]");
}

/// Of a driver built for size: functions one behind another at any address,
/// with instructions ordinary code hasn't, one that ends with a jump to one
/// further on. All at once: a second look finds no more.
#[test]
fn a_drivers_callbacks() {
    let e = Env::new(&["callbacks"]);
    e.obj("open callbacks");
    let all = e.rows("fn ls");
    assert_eq!(all.len(), 9, "{all:?}");
    e.obj("open --recover");
    assert_eq!(e.rows("fn ls"), all);
    // what a call through a pointer reaches is not among the accesses
    has(
        &e.run("fn mem start --depth 1").err,
        &[
            "1 call through a pointer was not followed, so what it reaches isn't here: start (1); `rda cg callees start`",
        ],
    );
}

/// What a pointer refers to beside the code is data where the program says
/// so: a Mach-O's strings and constants are executable as its code is, and a
/// small number reads as an ARM64 trap.
#[test]
fn data_beside_code_is_no_function() {
    let e = Env::new(&["firmware"]);
    e.obj("open firmware");
    assert_eq!(col(&e.rows("str ls"), "value"), ["firmware fixture"]);
    let of = "sorted({rda.ida.section(rda.ida.seg(f)) for f in rda.ida.functions()})";
    lacks(&e.ok(&["py", of]), &["const", "rodata", "string"]);
}

#[test]
fn an_interpreters_labels_are_no_functions() {
    let e = Env::new(&["threaded"]);
    e.ok("open threaded");
    // the two of `cbs`, `run` as far as IDA follows it, the label that only
    // returns (IDA's), and the entry
    assert_eq!(
        col(&e.rows("fn ls"), "address size"),
        [
            "002011b0 9",
            "002011c0 5",
            "002011d0 23",
            "00201275 1",
            "00201280 97"
        ]
    );
}

/// Two functions end with a jump to either of two more, and those lie right
/// behind the first: IDA has all of it as one.
#[test]
fn two_shared_tails() {
    let e = Env::new(&["tails"]);
    e.ok("open tails");
    assert_eq!(
        col(&e.rows("fn ls"), "address size"),
        [
            "00201200 11",
            "00201210 4",
            "00201220 19",
            "00201233 4",
            "00201237 4",
            "00201300 27"
        ]
    );
}

/// Nothing says where these are: no call, no pointer, no unwind table, no
/// symbol. IDA leaves some of them out, on x86-64 seven of twelve.
#[test]
fn functions_nothing_refers_to() {
    // `used`, `stop`, `leaf`, `framed`, `looped`, `early`, `tail`, `checked`,
    // `never`, `pick`, `last` and the entry: where each is, and its size
    let programs = [
        (
            "unreferenced_mips",
            [
                (0x20170, 56),
                (0x201a8, 28),
                (0x201c4, 48),
                (0x201f4, 76),
                (0x20240, 92),
                (0x2029c, 100),
                (0x20300, 44),
                (0x2032c, 64),
                (0x2036c, 36),
                (0x20390, 228),
                (0x20474, 48),
                (0x204a4, 36),
            ],
        ),
        (
            "unreferenced_thumb",
            [
                (0x2015c, 22),
                (0x20172, 16),
                (0x20182, 12),
                (0x2018e, 22),
                (0x201a4, 44),
                (0x201d0, 46),
                (0x201fe, 14),
                (0x2020c, 22),
                (0x20222, 16),
                (0x20234, 128),
                (0x202b4, 18),
                (0x202c6, 22),
            ],
        ),
        (
            "unreferenced_riscv64",
            [
                (0x10011ac, 32),
                (0x10011cc, 18),
                (0x10011de, 26),
                (0x10011f8, 52),
                (0x100122c, 52),
                (0x1001260, 68),
                (0x10012a4, 24),
                (0x10012bc, 38),
                (0x10012e2, 30),
                (0x1001300, 170),
                (0x10013aa, 26),
                (0x10013c4, 32),
            ],
        ),
        (
            "unreferenced_x86_64",
            [
                (0x1001190, 15),
                (0x10011a0, 24),
                (0x10011c0, 11),
                (0x10011d0, 35),
                (0x1001200, 150),
                (0x10012a0, 53),
                (0x10012e0, 13),
                (0x10012f0, 23),
                (0x1001310, 20),
                (0x1001330, 128),
                (0x10013b0, 14),
                (0x10013c0, 22),
            ],
        ),
    ];
    let e = Env::new(&programs.map(|(name, _)| name));
    for (name, functions) in programs {
        e.ok(&format!("open {name}"));
        let expected = functions.map(|(at, size)| format!("{at:08x} {size}"));
        let found = col(&e.rows(&format!("-d {name} fn ls")), "address size");
        assert_eq!(found, expected, "{name}");
    }
}

/// PowerPC: once a function is made, IDA lays an array over the zeros behind
/// it and the first instructions of the next, which is one all the same.
#[test]
fn code_under_an_array() {
    let e = Env::new(&["covered"]);
    e.ok("open covered");
    assert_eq!(
        col(&e.rows("fn ls"), "address size"),
        [
            "10010160 8",
            "10010180 16",
            "100101a0 24",
            "100101c0 28",
            "100101e0 20",
            "10010200 28",
            "10010220 12",
            "10010240 36"
        ]
    );
}

/// What lies between functions and is no function, nor is said to be one:
/// numbers that read as code at first, the cases of a `switch` IDA has no
/// table of, the rest of a function behind a call that may return, a part
/// that goes back into the function before it, an interpreter's labels, one
/// that jumps to another too, and what may be two functions, or one with a
/// loop. One that IDA has the end of alone is whole, and one with a hash
/// before it starts behind that.
#[test]
fn what_lies_between_functions() {
    let e = Env::new(&["unreferenced_none"]);
    e.ok("open unreferenced_none --no-recover");
    // IDA makes functions of some of it itself, and here it has the table
    let found = "R = rda.recover; made = (0x201140, 0x201160, 0x201180, 0x2011c0, 0x2011d0)\n\
                 for f in list(rda.ida.functions()):\n    \
                     if f not in made: ida_funcs.del_func(f)\n\
                 for at, _ in rda.ida.chunks(0x201180)[1:]: ida_funcs.remove_func_tail_ea(0x201180, at)\n\
                 ida_nalt.del_switch_info(0x201190)\n\
                 for x in list(rda.ida.refs_from(0x201190)): ida_xref.del_cref(0x201190, x.to, False)\n\
                 none = [hex(at) for at in (0x201170, 0x2011a0, 0x2011b0, 0x2011d9) if rda.ida.func_start(at) is None]\n\
                 ida_funcs.add_func(0x201225)\n\
                 spans = [(s.start_ea, s.end_ea) for s in R.flow.code_sections()]\n\
                 found = R.unreferenced.find(spans, R.gaps.Records([]))\n\
                 [none, [(hex(f), hex(r.end)) for f, r in found.items()], hex(found[0x201220].part)]";
    assert_eq!(
        e.ok(&["py", found]).trim(),
        "[[\"0x201170\",\"0x2011a0\",\"0x2011b0\",\"0x2011d9\"],\
         [[\"0x2011f0\",\"0x2011fc\"],[\"0x201200\",\"0x201217\"],[\"0x201220\",\"0x201225\"],\
         [\"0x201270\",\"0x201274\"],[\"0x2012a0\",\"0x2012a1\"]],\"0x201225\"]"
    );
}

/// A function that a person made of the end of one, before the pass was
/// there: it stays theirs, with what they said of it.
#[test]
fn the_end_a_person_made_a_function() {
    let e = Env::new(&["unreferenced_none"]);
    let early = || {
        let rows = e.rows("fn ls -f 'address >= 0x201220 and address < 0x201231'");
        col(&rows, "address name")
    };
    e.ok("open unreferenced_none --no-recover");
    e.ok(&["py", "ida_funcs.del_func(0x201225)"]);
    e.ok("fn create 0x201225");
    e.ok(&["type", "apply", "0x201225", "int rest(int a, char *b)"]);
    let theirs = early();
    e.ok("open unreferenced_none --recover");
    assert_eq!(early(), theirs);
    has(&e.ok("dec 0x201225"), &["char *b"]);
}

/// Numbers that ARM64 reads as instructions, and the instruction behind a
/// return that SPARC, which rda doesn't read, runs before it.
#[test]
fn what_reads_as_code() {
    let e = Env::new(&["udf", "sparc"]);
    for (program, functions) in [
        ("udf", vec!["00210120 8", "00210130 12", "00210170 8"]),
        (
            "sparc",
            vec!["00200120 24", "00200138 8", "00200140 20", "00200154 8"],
        ),
    ] {
        e.ok(&["open", program]);
        assert_eq!(
            col(&e.rows(&["-d", program, "fn", "ls"]), "address size"),
            functions
        );
    }
}

#[test]
fn the_ends_of_functions() {
    let e = Env::new(&["ends"]);
    e.obj("open ends");
    assert_eq!(
        col(
            &e.rows("fn ls -f 'address >= 0x10c0 and address < 0x4000'"),
            "name size chunks"
        ),
        [
            "checked 51 -",
            "sub_1150 18 -", // only a pointer refers to it
            "one 20 -",
            "two 22 -",
            "sub_11B0 22 -", // `one` and `two` end with a jump to it
            "traps 19 -",
            "logs 26 -",
            "quits 12 -",
            "warns 22 -",
            "gives_up 9 -",
            "hands_over 5 -",
            "raises 9 -",
            "mentions 24 -",
            "usage 25 -",
            "only 20 -",
            "between 17 -",
            "sub_12F0 10 -", // `only` alone does
            "fails 66 2",    // each with its `.cold`
            "guarded 28 2",
            "rare 88 2",
            "aborts 21 2",
            "sub_1390 72 -", // a pointer, again
            "tells 12 -",
            "alerts 12 -",
            "found 73 -",
        ]
    );
    let r = &e.obj("info")["recovered"];
    assert_eq!(pick(r, "functions_unwound noreturn_unwound"), "3 1");
    let c = e.ok("dec checked");
    has(&c, &["stop(\"no pointer\"", "stop(\"too far\"", "use("]);
    assert!(!c.contains("sub_1150"), "it runs into the next: {c}");
    has(&e.ok("dec one"), &["return sub_11B0(a1,"]);
    // `log_it(x); __builtin_trap();` says nothing of `log_it`
    has(&e.ok("dec logs"), &["log_it(", "return use(a1);"]);
    has(&e.ok("dec warns"), &["complain(0);", "use(a1) - 5"]);
    has(&e.ok("dec only"), &["return sub_12F0(a1,"]);
    has(&e.ok("dec guarded"), &["__builtin_trap();", "use("]);
    has(&e.ok("dec mentions"), &["raise_it(0", " + 1"]);
    // what follows a call that returns: in code IDA had left out; in an `if`
    // the compiler put behind the rest
    has(
        &e.ok("dec sub_1390"),
        &["tell(1);", " = 1;", " = use(", " - 1;"],
    );
    has(&e.ok("dec found"), &["alert(1);", "use(a2 + 2);", " + 1;"]);
    let mut never = col(&e.rows("fn ls -f 'noret = true and size = 8'"), "name");
    never.sort();
    assert_eq!(never, ["abort", "stop"]);
}

/// cases.c, stripped: what lies right behind a switch's jump table is no
/// entry of it, and its last case's entry is.
#[test]
fn a_table_behind_a_switchs() {
    let e = Env::new(&["cases"]);
    e.obj("open cases");
    let users = |at: &str| loc_fns(&e.rows(&format!("xref to {at} -f 'kind = read'")));
    assert_eq!(users("0x1015c"), ["sub_20180"], "case 6");
    assert_eq!(users("0x10160"), [""; 0], "pairs[0].a");
    assert_eq!(users("0x10164"), ["sub_20210"], "pairs[0].b");
    assert_eq!(users("0x1016c"), ["sub_20210"], "pairs[1].b");
}

/// The NOPs and traps compilers and linkers fill up to a function with, as
/// IDA writes them: an `int 3`, an `xchg` and a `lea` that change nothing.
#[test]
fn filler_is_no_code() {
    let e = Env::new(&["ends"]);
    e.obj("open ends");
    // after `two`; then with a `lea` that does change its register
    for (lea, padding) in [("488d7600", 1), ("488d7601", 0)] {
        e.ok(&["patch", "bytes", "0x11a6", &format!("cc6690{lea}6690")]);
        let made = "import ida_bytes, ida_ua; a = 0x11a6; ida_bytes.del_items(a, 0, 9)\n\
                    while a < 0x11AF: a += ida_ua.create_insn(a)\na";
        assert_eq!(e.ok(&["py", made]).trim(), "4527");
        let gaps = e.rows("fn gaps -f 'address >= 0x11a6 and address < 0x11af'");
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!(i64::from(gaps[0]["padding"] == true), padding, "{gaps:?}");
    }
}

/// A stripped library, whose calls go through the linker's stubs and whose
/// data is reached through the GOT.
#[test]
fn a_stripped_library() {
    let e = Env::new(&["library", "library_x64"]);

    // ── x86-64: functions IDA leaves out and the unwind table names: one
    // nothing refers to, one whose record starts at the `nop` before it, and
    // a thunk only a pointer refers to, made with its jump (IDA ends it
    // after its `endbr64`)
    e.obj("open library_x64");
    let first = &e.rows("fn ls --limit 1")[0];
    assert_eq!(first["size"], 6, "the function, not the `nop`: {first}");
    assert_eq!(e.obj("info")["recovered"]["functions_unwound"], 2);
    assert_eq!(e.obj("fn get j_shown")["size"], 9);
    has(&e.ok("dec j_shown"), &["return shown();"]);
    assert_eq!(e.rows("fn gaps -f 'NOT padding'").len(), 0);
    // a case whose label stands on another's shows the body they share; a
    // negative one is found as given, and as Hex-Rays prints it
    for c in ["4", "5"] {
        has(
            &e.ok(&["dec", "kind", "--case", c]),
            &["case 4:", "case 5:", "mark(a1, 1);", "break;"],
        );
    }
    let minus = e.ok("dec kind --case -3");
    has(&minus, &["case 0xFFFFFFFD:", "far("]);
    assert_eq!(e.ok("dec kind --case 0xfffffffd"), minus);
    // -7 is 0xF9 in a switch on a byte, not in this one on an `int`
    has(&e.ok("dec code --case 0xf9"), &["case 0xF9:", "near(2)"]);
    let r = e.run("dec code --case -7");
    has(&r.err, &["no case -7 in code's C"]);
    // no such case, but an `if`: a compiler makes those of some switches
    let r = e.run("dec near --case 0x54321");
    has(&r.err, &["near's C has no switch; what compares with it:"]);
    assert!(
        r.out
            .lines()
            .any(|l| l.starts_with('>') && l.contains("0x54321")),
        "{r:?}"
    );
    // two in the block of another's
    let nested = "rda.cases._compared(['if ( a == 7 )', '{', '  if ( b == 7 )', '    f();', \
                  '  if ( c != 7 )', '    g();', '}', 'h(d == 7);'], 7)[:2]";
    assert_eq!(
        e.ok(&["py", nested]).split_whitespace().collect::<String>(),
        "[[[0,1,2,3,4,5,6],[7]],[0,2,4,7]]"
    );
    // a goto's label at column 0 ends no block; a condition may take lines
    let long = "rda.cases._compared(['if ( a == 7 )', '{', '  f();', 'LABEL_4:', '  g();', '}', \
                'if ( b', '  || c != 7 )', '{', '  h();', '}', 'if ( d )', '{', '}', 'return 0;', 'LABEL_9:', \
                'k();'], 7)[:2]";
    assert_eq!(
        e.ok(&["py", long]).split_whitespace().collect::<String>(),
        "[[[0,1,2,3,4,5],[6,7,8,9,10,11,12,13,14]],[0,7]]"
    );
    // a function that calls itself, through its stub, is a caller of its own
    assert_eq!(
        loc_fns(&e.rows("xref to walk -f 'kind = call'")),
        ["walk", "walk", "start"]
    );
    assert_eq!(
        loc_fns(&e.rows("find calls walk")),
        ["walk", "walk", "start"]
    );
    // `p[-2]`, `p[i - 3]`
    assert_eq!(col(&e.rows("fn mem before"), "offset"), ["-0x8", "-0xc"]);
    // a variable reached by its GOT cell alone
    assert_eq!(
        col(&e.rows("xref to current"), "loc kind via"),
        [
            "select+0x4 offset current_ptr",
            "select+0xb write -",
            "current_ptr offset -"
        ]
    );
    // a thunk of its own, in no section of stubs, is one of the function's
    // users, not another address of it: the table that holds it holds it
    // alone
    let users = col(&e.rows("xref to shown"), "loc kind via");
    assert!(users.contains(&"j_shown+0x4 jump -".into()), "{users:?}");
    assert_eq!(col(&e.rows("xref to j_shown"), "loc kind"), ["hook offset"]);

    // ── AArch64
    e.obj("open library");
    e.ok("use library");
    // callers and callees are the functions, not the stubs between them; the
    // ELF's own tables (its headers, its symbols) are no use of a function
    assert_eq!(
        col(&e.rows("xref to pick -f 'kind = call'"), "loc via"),
        ["start+0x30 .pick"]
    );
    let all = |a: &str| e.rows(&format!("xref to pick {a}")).len();
    assert_eq!((all(""), all("--all")), (3, 6));
    assert_eq!(col(&e.rows("cg callers mark"), "name"), ["kind", "start"]);
    assert_eq!(
        col(&e.rows("cg callees start"), "name"),
        [
            "select", "mark", "pick", "entry_of", "far", "near", "kind", "walk", "before", "code"
        ]
    );
    assert_eq!(
        loc_fns(&e.rows("find calls far")),
        ["kind", "kind", "code", "code", "start"]
    );
    assert!(
        loc_fns(&e.rows("xref to table")).contains(&"entry_of".into()),
        "data by its GOT cell"
    );

    // constants two instructions make: ADD #0x12, LSL #12; then ADD, CMP or
    // CMN #0x345
    let at = |v: &str| col(&e.rows(&["find", "const", v]), "loc kind");
    assert_eq!(at("0x12345"), ["far+0x4 built"]);
    assert_eq!(at("-0x12345"), ["near+0x14 built"]);
    assert_eq!(at("0x54321"), ["near+0x8 built"]);

    // a prototype reaches the C of callers through the stub
    e.ok("type create 'struct cell { unsigned short a; unsigned b[4]; unsigned char c; }; struct dev { unsigned id; struct cell in[3]; struct dev *next; };'");
    e.ok("type apply start 'unsigned start(struct dev *d, int i)'");
    let guessed = e.ok("dec start");
    assert!(!guessed.contains("mark(d, i);"), "{guessed}");
    e.ok("type apply mark 'void mark(struct dev *d, int i)'");
    has(&e.ok("dec start"), &["mark(d, i);"]);
    e.ok("undo");
    assert!(!e.ok("dec start").contains("mark(d, i);"));

    // members of an element: at a constant index, and at a variable one
    let want = [
        "load 0x3c cell.b - -".to_string(),
        "load 0x18 cell.c i 24".to_string(),
    ];
    e.ok("type apply pick 'unsigned pick(struct dev *d, int i)'");
    let what = "kind offset field index scale";
    assert_eq!(col(&e.rows("fn mem pick"), what), want);
    // the same from pointer arithmetic, before `struct dev` is known
    e.ok("type apply pick 'unsigned pick(char *d, int i)'");
    assert_eq!(
        col(&e.rows("fn mem pick"), "kind offset"),
        ["load 0x3c", "load 0x18"]
    );
    e.ok("type apply mark 'void mark(struct dev *d, int i)'");
    assert_eq!(
        col(&e.rows("fn mem mark"), "kind offset value field"),
        ["store 0x4 0x88 cell.a"]
    );
    // a member that is an array of structures: every access in it, whichever
    // of theirs it is to
    e.ok("type apply pick 'unsigned pick(struct dev *d, int i)'");
    assert_eq!(
        col(&e.rows("xref to dev.in"), "loc kind field"),
        [
            "pick+0x4 read cell.b",
            "pick+0xc read cell.c",
            "mark+0xc write cell.a"
        ]
    );
}

#[test]
fn tail_jumps_out() {
    let e = Env::new(&["tail.o"]);
    e.obj("open tail.o");
    // a tail jump into another image returns: only the trap, and the tail
    // call to it, stay noreturn; the caller IDA cut at the call (the rest
    // made a sub_ of its own) is whole again, prototype and all
    assert_eq!(col(&e.rows("fn ls -f noret"), "name"), ["_trap", "_drop"]);
    assert!(e.rows("fn ls -f 'name ^ sub_'").is_empty());
    has(
        &e.ok("dec _session"),
        &[
            "__int64 __fastcall session(",
            "lock(a1);",
            "return (unsigned int)power(a1) + 1;",
        ],
    );
    let o = e.obj("info");
    assert_eq!(
        pick(&o["recovered"], "returning noreturn prototypes_from_names"),
        "2 0 2",
        "{o}"
    );
    // a function whose name takes a type IDA lacks has the prototype the
    // name says, so each call has its arguments: a `this` where its code
    // reads the register one adds (sample), none where it can't tell
    // (count: a namespace's function, or a static method)
    let array = "ns::array<unsigned long long,3ul> *";
    assert_eq!(
        e.obj("fn get ns::Sampler::sample")["signature"],
        format!("__int64 __fastcall ns::Sampler::sample(ns::Sampler *this, {array}, {array})")
    );
    assert_eq!(
        e.obj("fn get fill")["signature"],
        format!("__int64 __fastcall fill({array}, int)")
    );
    assert!(e.obj("fn get ns::tgrp::count").get("signature").is_none());
    has(
        &e.ok("dec run"),
        &[&format!(
            "ns::Sampler::sample((ns::Sampler *)(a1 + 0x10), ({array})(a1 + 0x70), ({array})(a1 + 0x80));"
        )],
    );
    // dis prints what find insn searches: IDA's line (a system register by
    // its name, none it adds: `RET`), one IDA has no name for as Linux
    // spells it
    let d = e.ok("dis _wait");
    has(
        &d,
        &["MRS     X8, S3_7_C15_C14_7", "MRS     X0, CNTVCT_EL0"],
    );
    assert!(
        d.lines()
            .last()
            .is_some_and(|l| l.trim_end().ends_with("RET")),
        "{d}"
    );
    for (find, loc) in [
        ("x8, S3_7_C15_C14_7", "_wait"),
        ("mrs x0, cntvct_el0", "_wait+0x8"),
    ] {
        assert_eq!(col(&e.rows(&format!("find insn '{find}'")), "loc"), [loc]);
    }
    // find sysreg reads the encoding, so any name dis prints finds it, and
    // a PSTATE field's MSR (immediate) as well
    for (find, rows) in [
        (
            "S3_7_C15_C14_7",
            &[
                "_wait read S3_7_C15_C14_7",
                "_guard+0x4 write S3_7_C15_C14_7",
            ][..],
        ),
        ("s3_7_c15_c14_7 --read", &["_wait read S3_7_C15_C14_7"]),
        ("cntvct_el0", &["_wait+0x8 read S3_3_C14_C0_2"]),
        ("PAN --write", &["_guard write -", "_guard+0x8 write -"]),
        ("PAN --read", &[]),
        // a name the scope doesn't use, but the database does
        ("cntvct_el0 -f 'function ~ guard'", &[]),
    ] {
        assert_eq!(
            col(
                &e.rows(&format!("find sysreg {find}")),
                "loc access encoding"
            ),
            rows,
            "{find}"
        );
    }
    e.fails(
        "find sysreg CNTVCT",
        1,
        &["no MRS or MSR here names CNTVCT", "near it: CNTVCT_EL0"],
    );
    // a C symbol as the C prints it
    assert_eq!(e.obj("fn get session")["name"], "_session");
    // IDA's argument comments are none of yours: before a tail jump into
    // the image whose function `sym copy` typed, and a type without the
    // parameter's const
    e.ok(r#"py "import idc; idc.SetType(0x100004, 'void __fastcall f(void *lck);')""#);
    e.ok("type apply _lock 'void f(const void *)'");
    let ida = [("_lock", "lck"), ("_session+0xc", "void *")];
    for (at, text) in ida {
        e.ok(&[
            "py",
            &format!("idc.set_cmt(rda.target.resolve({at:?}), {text:?}, 0)"),
        ]);
    }
    e.ok("cmt set _power 'two, always'");
    // told by what they are where rda kept no record (an older rda's
    // database); here a script's comment is a person's, whatever it says,
    // but for one IDA had put there itself (`lck`)
    assert_eq!(
        col(&e.rows("cmt ls"), "loc text"),
        ["_power two, always", "_session+0xc void *"]
    );
    e.ok("py 'rda.origin.seen(0)'");
    assert_eq!(col(&e.rows("cmt ls"), "loc text"), ["_power two, always"]);
    // the same words from `cmt set` are yours
    e.ok("cmt set _lock lck");
    assert_eq!(
        col(&e.rows("cmt ls"), "loc text"),
        ["_lock lck", "_power two, always"]
    );
    e.ok("undo");
    let x = e.ok("export");
    assert!(
        x.contains(" 1 comment") && !x.contains(" 1 comments"),
        "{x}"
    );
}
