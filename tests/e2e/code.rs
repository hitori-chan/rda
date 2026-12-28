//! Code: AArch64 objects and calls, wide strings, `fn mem` and its trees, tail jumps, call
//! arguments, members.

use super::*;

#[test]
fn arm64_object() {
    let e = Env::new(&["pac.o"]);
    e.obj("open pac.o");
    let f = e.rows("fn ls");
    let n = col(&f, "name");
    for want in ["Base::stop", "Dev::boot", "Chan::submit", "put_magic"] {
        assert!(n.iter().any(|x| x == want), "{want}: {n:?}");
    }
    // fn ls leaves mangled names and signatures out; --fields shows them, a
    // filter sees them anyway
    let dev = f.iter().find(|r| r["name"] == "Dev::boot").unwrap();
    assert_eq!(pick(dev, "mangled signature"), "- -");
    let dev = e.rows("fn ls -f 'mangled = _ZN3Dev4bootEv' --fields name,mangled,signature");
    assert_eq!(pick(&dev[0], "name mangled"), "Dev::boot _ZN3Dev4bootEv");
    has(dev[0]["signature"].as_str().unwrap(), &["Dev *this"]);
    // qualified and mangled names both resolve
    assert_eq!(e.obj("fn get _ZN3Dev4bootEv")["name"], "Dev::boot");
    // a 64-bit constant built by movz/movk shows whole (IDA's macro)
    let d = e.ok("dis put_magic");
    assert!(
        d.lines().any(|l| l.contains("MOV") && l.contains("#0x")),
        "{d}"
    );
    // a vtable slot by its class, with its number as `class slots` and calls
    // give it: Dev::vtable+0x10 holds Dev::stop
    let slot = &e.rows("addr Dev::vtable+0x10")[0];
    assert_eq!(
        pick(slot, "loc vtable slot"),
        "Dev::vtable+0x10 Dev::vtable 0x0"
    );
    // fn mem: the virtual call's two loads, through the vtable pointer,
    // both into the call
    let r = e.rows("fn mem call_boot");
    assert_eq!(col(&r, "expr kind size"), ["a1 load 8", "*(a1)+0x8 load 8"]);
    assert!(
        r.iter()
            .all(|x| x["use"].as_str().is_some_and(|u| u.ends_with("(a1)"))),
        "{r:?}"
    );
    // a prototype its mangled name contradicts is refused
    e.fails(
        "type apply Dev::boot 'int (void *this, int a)'",
        2,
        &["takes 0 parameters besides this"],
    );
    // its reference names the vtable and the slot
    let x = e.rows("xref to Dev::stop");
    assert!(
        x.iter()
            .any(|r| pick(r, "vtable slot") == "Dev::vtable 0x0"),
        "{x:?}"
    );
}

/// What other tools came up empty on: callers found by x86 instruction
/// ids, strings searched in 8 bits only.
#[test]
fn aarch64_calls_and_wide_strings() {
    let e = Env::new(&["wide"]);
    e.obj("open wide");
    // calls on AArch64: BL, a tail call's B, a BLR through a pointer IDA
    // resolved
    assert_eq!(
        col(&e.rows("cg callers leaf"), "name"),
        ["twice", "tail", "indirect"]
    );
    assert_eq!(
        col(&e.rows("cg callees start"), "name"),
        ["use_strings", "twice", "tail", "indirect"]
    );
    assert_eq!(
        col(&e.rows("find calls leaf"), "loc kind"),
        [
            "twice+0x10 call",
            "twice+0x1c call",
            "tail+0x8 jump",
            "indirect+0x10 call"
        ]
    );
    // strings in UTF-16 and UTF-32 (the one-character UTF-16 strings IDA
    // made of UTF-32 text one string again: the `strings` pass), listed
    // and found in any case, with what refers to them
    let s = e.rows("str ls --refs");
    assert_eq!(
        col(&s, "value encoding"),
        [
            "lone-utf16-unreferenced utf-16",
            "wide-utf16-marker utf-16",
            "wide-utf32-marker utf-32",
            "narrow-ascii-marker -"
        ]
    );
    assert_eq!(pick(&s[2], "size refs"), r#"72 ["use_strings+0x10"]"#);
    assert_eq!(
        col(&e.rows("find str WIDE-UTF32"), "value encoding"),
        ["wide-utf32-marker utf-32"]
    );
    assert_eq!(
        col(&e.rows("find str utf16-"), "value"),
        ["lone-utf16-unreferenced", "wide-utf16-marker"]
    );
    // a wide string IDA defines no string for is found in memory
    let lone = s[0]["address"].as_str().unwrap();
    e.ok(&format!("py 'ida_bytes.del_items(0x{lone}, 0, 48)'"));
    assert_eq!(
        col(
            &e.rows("find str LONE-utf16"),
            "value encoding undefined size"
        ),
        ["lone-utf16-unreferenced utf-16 true 46"]
    );
}

/// Rust's literals lie side by side with no NUL between them: each is its
/// own text, not all that follows it.
#[test]
fn a_string_ends_where_its_literal_does() {
    let e = Env::new(&["literals"]);
    e.ok("open literals");
    assert_eq!(
        col(&e.rows("str ls n"), "value size"),
        [
            "GNU 4",
            "rust_eh_personality 20",
            "north by northwest 18",
            "east of eden 12",
            "crimsonultramarinechartreusevermilionaquamarine 47",
            "transparent 11",
            "connection refused 18",
            "broken pipe 11"
        ]
    );
    let find = |t: &str| col(&e.rows(&["find", "str", t]), "value undefined");
    assert_eq!(find("EDEN"), ["east of eden -"]);
    // text across two of them
    assert_eq!(
        find("westsouth"),
        ["north by northwestsouth of the border true"]
    );
    // what refers to one, a call's argument, a `char *` in a structure
    assert_eq!(
        col(&e.rows("find calls emit --args"), "loc arg0 arg1")[3],
        r#"say+0x18 "broken pipe" 0xb"#
    );
    let slices = "mem read stru_2600 --as 'struct { char *text; u64 len; }' -n 3";
    assert_eq!(
        col(&e.rows(slices), "text len"),
        [
            "north by northwest 0x12",
            "south of the border 0x13",
            "east of eden 0xc"
        ]
    );
    // memory's text ends where the literals beside it start
    e.ok("py 'ida_bytes.del_items(0x3c2, 0, 19)'");
    assert_eq!(find("BORDER"), ["south of the border true"]);
}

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

/// A prototype on an import says what the program can't: that it never
/// returns. Export lists it, and not the types IDA gives imports itself.
#[test]
fn an_imports_prototype() {
    let e = Env::new(&["unwind.dll", "hello"]);
    e.obj("open unwind.dll --name dll");
    e.obj("open hello --name elf");
    let work = |db: &str| {
        let all = e.ok(&["-d", db, "export"]);
        let lines: Vec<_> = all.lines().filter(|l| !l.starts_with('#')).collect();
        lines.join("\n")
    };
    assert_eq!((work("dll"), work("elf")), (String::new(), String::new()));
    e.ok(&[
        "-d",
        "dll",
        "type",
        "apply",
        "stop",
        "void __noreturn stop(const char *why)",
    ]);
    let c = e.ok("-d dll dec 0x180001020");
    has(&c, &["if ( a1 == 0 )\n    stop(\"no pointer\");"]);
    assert!(!c.contains("JUMPOUT"), "{c}");
    let line = "type apply 180002118 'void __noreturn(const char *why)'";
    assert_eq!(work("dll"), line);
    e.ok("-d dll undo");
    assert_eq!(work("dll"), "");
    // IDA has an import of a Windows program as a pointer
    has(
        &e.ok(&format!("-d dll {line}")),
        &["void (__noreturn *stop)(const char *why)"],
    );
    assert_eq!(work("dll"), line);
    // one that doesn't say so takes only half of that back, as in IDA
    let o = e.run("-d dll type apply stop 'void stop(const char *why)'");
    has(&o.err, &["IDA had stop as one that doesn't return"]);
    // elsewhere as the function
    let at = "[hex(a) for si in rda.ida.segments() if rda.ida.is_extern(si) for a in rda.ida.heads(si.start_ea, si.end_ea) \
              if ida_name.get_name(a) == 'printf'][0]";
    let at = e.ok(&["-d", "elf", "py", at]);
    let at = at.trim().trim_matches('"');
    e.ok(&[
        "-d",
        "elf",
        "type",
        "apply",
        at,
        "int printf(const char *what, ...)",
    ]);
    let line = work("elf"); // once, though it is a function outside the program's code
    assert!(line.ends_with(" 'int(const char *what, ...)'"), "{line}");
    assert_eq!(line.lines().count(), 1, "{line}");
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
fn strings_listed_again_after_a_change() {
    let e = Env::new(&["literals"]);
    e.ok("open literals");
    let all = || col(&e.rows("str ls"), "address value");
    let was = all();
    let at = e.rows("str ls 'east of eden'")[0]["address"]
        .as_str()
        .unwrap()
        .to_owned();
    e.ok(&["patch", "bytes", &at, "57"]); // `W`
    assert_eq!(col(&e.rows("str ls 'of eden'"), "value"), ["Wast of eden"]);
    e.ok("undo");
    assert_eq!(all(), was);
    // the item undefined, and a string made of a part of it, by a script
    e.ok(&[
        "py",
        &format!("ida_bytes.del_items(0x{at}, 0, 12); ida_bytes.create_strlit(0x{at}, 4, 0)"),
    ]);
    assert_eq!(col(&e.rows("str ls east"), "value size"), ["east 4"]);
    // and within one, that lists them, changes bytes and lists them again
    let twice = format!(
        "f = lambda: [t for _, _, _, t in (x[:4] for s in rda.ida.segments() for x in rda.syms._strings_of(s)) if t == 'eest']\n\
         a = f(); ida_bytes.put_byte(0x{at} + 1, 0x65); [len(a), len(f())]"
    );
    assert_eq!(e.ok(&["py", &twice]).trim(), "[0,1]");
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

/// offsets.cpp: an offset for each function; read from AArch64's
/// instructions, and from Hex-Rays' microcode on every other processor.
#[test]
fn an_offset_from_any_pointer() {
    let of = [
        ("0x110", "reads read"),
        ("0x120", "writes write"),
        ("0x130", "writes_float write"),
        ("0x140", "sets read,sets write"),
        ("0x150", "adds read,adds write"),
        ("0x160", "through_a_field read"),
        ("0x170", "of_a_result read"),
        ("0x180", "after_a_call read"),
        ("0x190", "either read"),
        ("0x1a4", "one_of_two read"),
        ("0x1b0", "one_of_two read"),
        ("0x1c0", "in_a_loop write"),
        ("0x1d0", "of_an_array read"),
        ("0x1d8", ""),
        ("0x260", "of_a_grid read"),
        ("0x270", "of_what_a_call_wrote read"),
        ("0x280", "before_and_after read"), // and not at 0x2c0: the call gave it another
        ("0x290", "before_and_after read"),
        ("0x2a0", "of_the_second read"),
        ("0x2b0", "of_the_second read"),
        ("0x2c0", "of_its_bits read"),
        ("0x350", "of_what_a_call_kept read"),
        ("0x3d0", ""), // `n` was 2 before the call
        ("0x360", "of_what_is_pointed_to read"),
        ("0x3e0", ""),
        ("0x370", "of_a_difference read"),
        ("0x400", "of_a_cube read"),
        ("0x300", "in_a_leaf read"),
        ("0x310", "in_a_leaf read"),
        ("0x320", "in_a_leaf write"),
        ("0x330", "in_a_leaf read"),
        ("0x340", "in_a_leaf read"),
        ("0x204", "in_a_case read"),
        ("0x214", "in_a_case read"),
        ("0x224", "in_a_case write"),
        ("0x234", "in_a_case read"),
        ("0x244", "in_a_case read"),
        ("0x250", "when_thrown write,when_thrown write"),
    ];
    let objects = [
        ("offsets_x86_64.o", ["rdi", "rsi"]),
        ("offsets_i386.o", ["arg_0", "arg_4"]),
        ("offsets_armv7.o", ["R0", "R1"]),
        ("offsets_aarch64.o", ["X0", "X1"]),
        ("offsets_mips.o", ["$a0", "$a1"]), // a global's address in two halves
        ("offsets_static.o", ["rdi", "rsi"]), // in a register's low half
        ("offsets_kernel.o", ["rdi", "rsi"]), // in the access itself
        ("offsets.so", ["rdi", "rsi"]),     // or read from the global offset table
    ];
    let e = Env::new(&objects.map(|(object, _)| object));
    for (object, [first, second]) in objects {
        e.obj(&format!("open {object}"));
        let ask = |at: &str| e.rows(&format!("-d {object} xref to {at}"));
        for (off, want) in of {
            let rows = ask(&format!("'*($p + {off})'"));
            let got: Vec<_> = rows
                .iter()
                .map(|r| {
                    let f = r["loc"].as_str().unwrap().split('+').next().unwrap();
                    format!("{f} {}", r["kind"].as_str().unwrap())
                })
                .collect();
            assert_eq!(got.join(","), want, "{object} {off}");
        }
        // where the pointer came from, what is written, an index
        assert_eq!(
            col(&ask("'*($p + 0x224)'"), "expr value base"),
            [format!("{first}+0x224 0x3 on entry")]
        );
        assert_eq!(
            col(&ask("'*($p + 0x250)'"), "expr value base"),
            vec![format!("{first}+0x250 0x1 on entry"); 2]
        );
        assert_eq!(
            col(&ask("'*($p + 0x1c0)'"), "expr k"),
            [format!("{first}+0x1c0+0x40*k 0")]
        );
        has(
            &e.run(&format!("-d {object} xref to '*($p + 0x1d8)'")).err,
            &[
                "1 more access reaches *($p + 0x1d8) only through an index",
                "(k=2)",
            ],
        );
        // the arguments, in the first block too, and a pointer a call was given the address of
        assert_eq!(
            col(&ask("'*($p + 0x2a0)'"), "expr base"),
            [format!("{second}+0x2a0 on entry")]
        );
        for (off, from) in [("0x270", "loaded"), ("0x280", "loaded"), ("0x290", "on")] {
            let base = col(&ask(&format!("'*($p + {off})'")), "base");
            assert!(base[0].starts_with(from), "{object} {off}: {base:?}");
        }
        // what a call may have changed, or another turn of the loop, is no constant
        for off in ["0x350", "0x360", "0x370"] {
            let expr = col(&ask(&format!("'*($p + {off})'")), "expr");
            assert_eq!(expr, [format!("{first}+{off}+0x40*k")], "{object}");
        }
        // an array's field, whatever its elements' size, or where its index starts
        for (array, size) in [("six", "0x18"), ("seven", "0x1c")] {
            assert_eq!(
                loc_fns(&ask(&format!("'*(&{array} + {size}*$k + 4)'"))),
                [
                    format!("of_{array}"),
                    format!(
                        "of_{array}_{}",
                        if array == "six" {
                            "before"
                        } else {
                            "from_the_last"
                        }
                    )
                ],
                "{object}"
            );
        }
        // one of two, each at its place
        for at in ["primes+0xc", "primes+0x10"] {
            let rows = ask(&format!("{at} -f 'kind = read'"));
            assert_eq!(loc_fns(&rows), ["of_either_entry"], "{object} {at}");
        }
        // a global's, by an index the code bounds
        let last = ask("table+0x1c");
        assert_eq!(loc_fns(&last), ["of_a_table"], "{object}: {last:?}");
    }
}

/// What the processor's odder instructions read and write, as the comments
/// in accesses_*.s have it.
#[test]
fn an_instruction_reads_and_writes() {
    let e = Env::new(&["accesses_x86_64.o", "accesses_armv7.o"]);
    for (object, source) in [
        (
            "accesses_x86_64.o",
            include_str!("../fixtures/accesses_x86_64.s"),
        ),
        (
            "accesses_armv7.o",
            include_str!("../fixtures/accesses_armv7.s"),
        ),
    ] {
        e.obj(&format!("open {object}"));
        let mut wrong = vec![];
        for (code, says) in source.lines().filter_map(|l| l.split_once("//: ")) {
            let (off, want) = says.split_once(' ').unwrap_or((says, ""));
            let rows = e.rows(&format!("-d {object} xref to '*($p + {off})'"));
            let lost = col(&rows, "base").iter().any(|b| b == "unknown");
            if lost || col(&rows, "kind size").join(",") != want {
                wrong.push(format!("{}: {rows:?}", code.trim()));
            }
        }
        assert!(wrong.is_empty(), "{object}\n{}", wrong.join("\n"));
    }
}

/// An address as rda prints it is that address, also where a symbol has it
/// for its name: a line of an export must not rename another function.
#[test]
fn a_symbol_named_like_an_address() {
    let e = Env::new(&["flash.bin"]);
    e.obj("open flash.bin --processor arm:ARMv7-M --base 0xc0000000");
    let rows = e.rows("fn ls");
    let (a, b) = (pick(&rows[0], "address"), pick(&rows[1], "address"));
    assert!(a.starts_with("c00000"), "{a}");
    e.ok(&["sym", "rename", &b, &a]);
    let o = e.run(&["fn", "get", &a, "--fields", "address", "-o", "ids"]);
    assert_eq!(o.out.trim(), a);
    let note = format!("took the address {a}, not the symbol of that name at {b}");
    has(&o.err, &[&note]);
    // as a name it is found by what isn't an address
    assert_eq!(pick(&e.rows(&["sym", "ls", &a])[0], "address"), b);
    e.ok(&["sym", "rename", &a, "first"]);
    assert_eq!(pick(&e.obj("fn get first"), "address"), a);
    e.ok("export --out notes.rda");
    e.ok("undo");
    e.ok("batch notes.rda");
    assert_eq!(pick(&e.obj("fn get first"), "address"), a);
    assert_eq!(pick(&e.obj(&["fn", "get", &b]), "name"), a);
}

/// flash.bin: an address from a literal pool, and what lies among the code
/// but isn't any, in an image of one segment.
#[test]
fn in_a_raw_image() {
    let e = Env::new(&["flash.bin"]);
    e.obj("open flash.bin --processor arm:ARMv7-M --base 0x8000000");
    let at = |ea: &str| col(&e.rows(&format!("xref to {ea}")), "from kind");
    assert_eq!(at("0x8000084"), ["08000048 read"]);
    assert_eq!(at("0x8000068"), ["08000056 read"]);
}

/// `table[i]` reaches a variable past `table` only where nothing bounds `i`.
#[test]
fn an_index_the_code_bounds() {
    let e = Env::new(&["masks.o", "index.o"]);
    e.obj("open masks.o");
    let users = |at: &str| loc_fns(&e.rows(&format!("xref to {at} --all -f 'kind = read'")));
    let last = users("table+0xc");
    let bounded = ["by_and", "by_ubfx", "by_shift", "by_field"];
    let more = [
        "by_byte", "by_none", "by_list", "by_post", "by_wrap", "by_down",
    ];
    assert_eq!(last, [&bounded[..], &more[..]].concat());
    // of a byte's 256, and of any number; 64 bytes at once
    assert_eq!(
        users("after"),
        ["by_byte", "by_none", "by_list", "by_wrap", "by_down"]
    );
    // an index that starts again at 0; one counted down to it
    assert_eq!(users("table")[8..], ["by_wrap", "by_down"]);

    // an offset made in parts, one shifted (`ADD X8, X0, #0x10,LSL#12`)
    let at = |off: &str, by: &str| {
        col(
            &e.rows(&format!(
                "xref to '*($p + {off})' --all -f 'function ~ {by}'"
            )),
            "loc expr",
        )
    };
    assert_eq!(at("0x11540", "far_"), ["far_up+0x8 X0+0x11540"]);
    assert_eq!(at("0x540", "far_"), ["far_down+0x8 X0+0x540"]);
    assert_eq!(at("0x1550", "far_"), [""; 0]);
    // a pointer checked, or null, is still that pointer; a vtable's slot is
    // no structure's field
    let o = e.run("xref to '*($p + 0x480)'");
    assert_eq!(
        col(&jsonl(&o.out), "loc expr"),
        [
            "by_bounds+0x14 X0+0x480",
            "by_null+0xc X0+0x480",
            "by_turns+0x8c p+0x480",
            "by_probe+0x14 X2+0x480",
            "by_sum+0xc p+0x480",
            "by_cases+0x90 X3+0x480+0x10*k",
            "by_held X20+0x480",
            "by_first X0+0x480+0x10*k"
        ]
    );
    has(
        &o.err,
        &[
            "1 more access reaches *($p + 0x480) only through an index",
            "1 more access reaches *($p + 0x480) through a signed pointer (a vtable's slot, most likely), \
           a read: by_vtable+0x14; --all lists it",
        ],
    );
    assert_eq!(
        at("0x480", "by_"),
        [
            "by_vtable+0x14 X9+0x480",
            "by_bounds+0x14 X0+0x480",
            "by_null+0xc X0+0x480",
            "by_turns+0x8c p+0x480",
            "by_probe+0x14 X2+0x480",
            "by_sum+0xc p+0x480",
            "by_cases+0x90 X3+0x480+0x10*k",
            "by_held X20+0x480",
            "by_first X0+0x480+0x10*k",
            "by_down+0x1c X0+0x680-0x40*k"
        ]
    );

    // a bound the code changes after it: less a number, added in a loop, in a
    // variable another function gets the address of, three in one
    e.obj("open index.o");
    let users = |at: &str| loc_fns(&e.rows(&format!("-d index.o xref to {at} -f 'kind = read'")));
    for (at, user) in [
        ("letters+4", "letter"),
        ("steps+0x20", "walk"),
        ("given+0x20", "changed"),
        ("grid+0x44", "tile"),
        // `cells[(op >> 4) - 1][op & 3].b`: each `b`
        ("cells+4", "above"),
        ("cells+0x34", "above"),
        ("cells+0x44", "above"),
    ] {
        assert_eq!(users(at), [user], "{at}");
    }
}

/// walks.c: a loop over one table names the next (its end), and belongs to
/// its own; so do an index from below and one into an array in a record.
#[test]
fn a_table_and_the_next() {
    let e = Env::new(&["walks_x86_64", "walks_x86_64.o", "walks_aarch64.o"]);
    for object in ["walks_x86_64", "walks_aarch64.o"] {
        e.obj(&format!("open {object} --name {object}"));
        e.obj(&format!(
            "-d {object} type apply big 'unsigned __int64[40000]'"
        ));
        let ask = |at: &str| {
            // IDA's own reference to a loop's end has no `expr`
            let o = e.run(&format!("-d {object} xref to {at} -f 'kind != offset'"));
            assert_eq!(o.code, 0, "{object} {at}: {o:?}");
            (jsonl(&o.out), o.err)
        };
        for (at, by) in [
            ("nodes+4", vec!["up", "from_the_last", "of_two"]),
            ("nodes+0x140", vec!["up_to_0", "one"]),
            ("nodes+0x3f8", vec!["down"]),
            ("behind+8", vec!["behinds"]),
            ("pair+0x14", vec!["set_pair", "get_pair"]),
            ("tab+0x14", vec!["get_tab", "of_two"]),
            ("'*(&tab + 0x10*$k)'", vec!["tab_before"]),
            ("recs+0x1c", vec!["in_a_record", "in_each", "words"]),
            ("last+4", vec!["after_the_last"]),
            ("last+0x1c", vec!["after_the_last"]),
            ("chars+0x140", vec!["by_char", "by_rest"]),
            ("chars+0x1fc", vec!["by_char"]), // by_rest at 71, in a note
            ("big[0x4000]", vec!["of_many"]),
            ("big+0x168", vec!["of_many", "by_minus"]),
            (
                "big+0x900",
                if object.ends_with(".o") {
                    vec!["of_many", "copies"]
                } else {
                    vec!["of_many"]
                },
            ), // no memcpy linked
            ("sums+0x10", vec!["adds", "sum"]),
            ("'*($p + 0x760)'", vec!["of_a_moved_pointer"]),
            ("'*($p + 0x7f8)'", vec!["of_a_slot"]),
            ("'*($p + 0x838)'", vec!["of_a_slot"]), // `p + 0x40`, if the store left it
        ] {
            assert_eq!(loc_fns(&ask(at).0), by, "{object} {at}");
        }
        // each row of the table; a walk by words is no record's
        let (rows, note) = ask("'*(&nodes + 0x10*$k + 4)'");
        assert_eq!(loc_fns(&rows).last().unwrap(), "of_two", "{rows:?}");
        assert_eq!(note, "", "{object}");
        let (rows, note) = ask("'*(&recs + 0x14*$k + 8)'");
        assert!(!loc_fns(&rows).contains(&"words".to_string()), "{rows:?}");
        has(&note, &["in steps of another size than 0x14", "words+"]);
        // nothing of `before`, nor of `tab` through a pointer to `pair`
        assert!(ask("before+4").0.is_empty(), "{object}");
        let other = e.rows(&format!("-d {object} xref to tab+0x14 --all -f other"));
        assert!(
            loc_fns(&other).contains(&"get_pair".to_string()),
            "{object}: {other:?}"
        );
        // what a pair of stores writes, and an exchange
        let value = |at: &str| {
            let rows = e.rows(&format!(
                "-d {object} xref to '*($p + {at})' -f 'kind = write'"
            ));
            col(&rows, "value").join(",")
        };
        assert_eq!([value("0x100"), value("0x108")], ["0", "-"], "{object}");
        assert_eq!(
            value("0x214"),
            if object.ends_with('4') {
                "&= 0xfffffffb"
            } else {
                "-"
            }
        );
        e.ok(&format!("-d {object} close --no-save"));
    }
    // an undefined table, whose size nothing says: IDA puts them 8 bytes apart
    for object in ["walks_x86_64.o", "walks_aarch64.o"] {
        e.obj(&format!("open {object} --name {object}"));
        let rows = e.rows(&format!(
            "-d {object} xref to '*(&nodes_of_theirs + 0x10*$k + 8)'"
        ));
        assert_eq!(loc_fns(&rows), ["of_their_nodes"], "{object}");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// reach.c: one answer for one program, whatever the processor and the
/// kind of file: an index of few bits, one below 0, a table chosen by its
/// address, an address left a number, an undefined symbol's.
#[test]
fn an_index_in_every_shape() {
    let objects = [
        "reach_x86_64.o",
        "reach_i386.o",
        "reach_i386",
        "reach_aarch64.o",
        "reach_armv7.o",
        "reach_riscv64.o",
        "reach.so",
        "reach_static",
    ];
    let e = Env::new(&objects);
    for object in objects {
        e.obj(&format!("open {object} --name {object}"));
        let ask = |at: &str| e.rows(&format!("-d {object} xref to {at}"));
        for (at, by) in [
            ("wide+0x34", vec!["inside"]), // nor `a_field`, whose offset is this address in reach.so
            ("tab+0x10", vec!["by_16", "either"]),
            ("tab+0x14", vec!["either"]),
            ("tab+0xf90", vec!["down_to_4", "a_quarter"]),
            ("tab+0xfa4", vec!["a_quarter"]),
            ("tab+0x1010", vec!["down_to_4", "a_quarter"]),
            ("tab+0x1014", vec!["a_quarter", "five_times"]),
            ("cells+0x40", vec!["either"]),
            ("cells+0x110", vec!["cleared"]),
            ("theirs+0x10", vec!["of_theirs", "of_a_letter"]),
            ("others+4", vec!["of_others"]),
        ] {
            let linked = ["cells+0x110", "theirs+0x10", "others+4"].contains(&at);
            if linked && object == "reach_static" || object == "reach_i386" && at == "others+4" {
                continue; // memset and the undefined symbols are at 0 there
            }
            assert_eq!(loc_fns(&ask(at)), by, "{object} {at}");
        }
        let numbers = ask("cells+0x220");
        assert_eq!(col(&numbers, "value"), ["0x8000000"], "{object}");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// signs.c: a number loaded with its sign goes below the element its table
/// is reached from, `c | 0x20` of one too, and one without a sign doesn't.
#[test]
fn an_index_loaded_with_its_sign() {
    let objects = ["signs_aarch64.o", "signs_x86_64.o", "signs_riscv64.o"];
    let e = Env::new(&objects);
    for object in objects {
        e.obj(&format!("open {object} --name {object}"));
        for (at, by) in [
            ("tab+0x180", vec!["by_short", "by_char", "by_lower"]),
            (
                "tab+0x2c0",
                vec!["by_short", "by_char", "by_byte", "by_lower"],
            ),
            ("before+0x80", vec![]),
        ] {
            let rows = e.rows(&format!("-d {object} xref to {at}"));
            assert_eq!(loc_fns(&rows), by, "{object} {at}");
        }
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// theirs.c, not linked: a loop loops, each of other files' variables has
/// its own uses, in the C too, and a function ends where its symbol does.
#[test]
fn what_a_linker_has_yet_to_do() {
    let objects = [
        "theirs_aarch64.o",
        "theirs_x86_64.o",
        "theirs_riscv64.o",
        "theirs_pic_riscv64.o",
    ];
    let e = Env::new(&objects);
    for object in objects {
        e.obj(&format!("open {object} --name {object}"));
        let users = |at: &str| {
            let mut by = loc_fns(&e.rows(&format!("-d {object} xref to {at}")));
            by.dedup();
            by
        };
        for (at, by) in [
            ("first+0x40", "both"),
            ("second", "one"),
            ("third", "in_third"),
            ("third+0x18", "in_third"),
            ("words+0xc", "fourth_word"),
            ("after", "set_after"),
            ("work", "total next tail"),
            ("give_up", "fails"),
        ] {
            assert_eq!(users(at).join(" "), by, "{object} {at}");
        }
        assert_eq!(users("third+0x20"), [""; 0], "{object}");
        let c = |f: &str| e.ok(&format!("-d {object} dec {f}"));
        assert!(c("in_third").contains("third"), "{object}");
        assert!(c("fourth_word").contains("words"), "{object}");
        let ours = c("in_ours");
        assert!(
            !ours.contains("(ours"),
            "{object}: a value read as an address\n{ours}"
        );
        let total = c("total");
        assert!(
            total.contains("work(") && total.contains("return"),
            "{total}"
        );
        assert!(!c("fails").contains("next"), "{object}: it runs on");
        for f in e.rows(&format!("-d {object} fn ls")) {
            assert!(!f["name"].as_str().unwrap().contains(".L"), "{object}: {f}");
        }
        e.ok(&format!("-d {object} fn get work"));
        e.ok(&format!("-d {object} open {object} --recover")); // again: nothing left to do
        assert_eq!(users("third+0x18"), ["in_third"], "{object} again");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// The `relocs` pass leaves a patched instruction as it is, in a database
/// from before there was the pass, and still does the rest.
#[test]
fn relocations_leave_a_patch() {
    let cases = [
        ("theirs_aarch64.o", "in_third", "1f2003d5"), // NOP for ADRP
        ("theirs_riscv64.o", "in_third", "13000000"),
        ("theirs_pic_riscv64.o", "in_third+0x4", "0335a500"), // another load
    ];
    let e = Env::new(&cases.map(|c| c.0));
    for (object, at, bytes) in cases {
        e.obj(&format!("open {object} --name {object} --no-recover"));
        e.obj(&format!("-d {object} patch bytes {at} {bytes}"));
        let listed = e.rows(&format!("-d {object} patch ls"));
        e.ok(&format!("-d {object} open {object} --recover"));
        assert_eq!(e.rows(&format!("-d {object} patch ls")), listed);
        let wrote = e.run(&format!("-d {object} patch export {object}.patched"));
        let over = "1 of the 1 patches (";
        has(&wrote.err, &[over, "lie over a relocation"]); // a linker writes there
        let now = e.ok(&format!("-d {object} dis {at} -n 1"));
        assert!(now.contains(bytes), "{object}\n{now}");
        let words = e.ok(&format!("-d {object} dec fourth_word"));
        assert!(words.contains("words"), "{object}\n{words}");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// `patch export` names the patches over a relocation: one IDA leaves out,
/// one a patch starts in the middle of; and no other.
#[test]
fn patches_over_relocations() {
    let cases = [
        ("theirs_x86_64.o", "one+0x5", "00", true), // in the field of its `mov`
        ("theirs_x86_64.o", "one", "90", false),    // its first byte
        ("theirs_riscv64.o", "0x4a", "0100", true), // c.nop for c.beqz
    ];
    let e = Env::new(&["theirs_x86_64.o", "theirs_riscv64.o"]);
    for (object, at, bytes, over) in cases {
        e.obj(&format!("open {object} --name {object}"));
        e.obj(&format!("-d {object} patch bytes {at} {bytes}"));
        let wrote = e.run(&format!("-d {object} patch export {object}.patched"));
        assert_eq!(wrote.err.contains("lie over"), over, "{at}: {wrote:?}");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// linux.c: the code behind static keys and after warnings, which Linux's
/// tables alone lead to, in two object files and a linked program.
#[test]
fn linuxs_tables() {
    let files = ["linux_x86_64.o", "linux_aarch64.o", "linux_linked"];
    let e = Env::new(&files);
    for file in files {
        let found = e.obj(&format!("open {file} --name {file}"));
        assert_eq!(found["static_keys"], 6, "{found}");
        assert_eq!(found["warnings"], 2, "{found}");
        let c = |f: &str| e.ok(&format!("-d {file} dec {f}"));
        let keyed = || {
            // what runs while the key is on, and while it is off
            for (f, key, on, off) in [
                ("when_static", "key_s", "slow(", "fast("),
                ("when_on", "key_a", "slow(", "fast("),
                ("when_off", "key_b", "fast(", "slow("),
                ("jump_on", "key_c", "fast(", "slow("),
                ("jump_off", "key_d", "slow(", "fast("),
            ] {
                let c = c(f);
                let at = |s: &str| c.find(s).unwrap_or_else(|| panic!("{file}: no {s}\n{c}"));
                assert!(at(&format!("if ( {key} != 0 )")) < at(on), "{file}\n{c}");
                assert!(at(on) < at(off), "{file}\n{c}");
            }
        };
        keyed();
        let traced = c("traced");
        let key = if file == "linux_linked" {
            "dword_"
        } else {
            "theirs[2]"
        };
        assert!(traced.contains(&format!("if ( {key}")), "{file}\n{traced}");
        let warned = c("warned");
        assert!(
            warned.contains("__WARN(") && warned.contains("slow(") && warned.contains("0xFFFFFFEA"),
            "{file}\n{warned}"
        );
        assert!(!c("bug").contains("__WARN("), "{file}: BUG() goes on");
        assert!(c("only").contains("return 0xFFFFFFFB"), "{file}");
        assert!(c("start").contains("traced("), "{file}: cut at a call");
        if file != "linux_aarch64.o" {
            let told = c("told"); // its trap is another function's, which returns
            assert!(
                told.contains("slow(") && told.contains("0xFFFFFFDF"),
                "{file}\n{told}"
            );
            // what its message, "%d%% of %-8s, %llu", asks for; the linked file's entry has none
            let asked = if file == "linux_linked" {
                r#" _SCT__WARN_trap("linux.c", (unsigned int)a1, "linux.c", 7);"#
            } else {
                r#" _SCT__WARN_trap("linux.c", a1, "linux.c", 7u);"#
            };
            assert!(
                told.contains(asked) && !told.contains("= _SCT"),
                "{file}\n{told}"
            );
            let called = e.run(&format!("-d {file} dec called")); // `call __x86_indirect_thunk_r11`
            has(&called.out, &["hook)(a1) + 0xE"]);
            lacks(&called.err, &["doesn't show"]);
            // `call __fentry__` takes no parameter away, `jmp __x86_return_thunk` returns
            for f in [
                "when_static",
                "when_off",
                "traced",
                "warned",
                "bug",
                "start",
            ] {
                let c = c(f);
                has(&c, &[&format!("{f}(__int64 a1)"), "return "]);
                lacks(&c, &["_fentry__", "thunk"]);
            }
        }
        for f in e.rows(&format!("-d {file} fn ls")) {
            let name = f["name"].as_str().unwrap();
            assert!(!name.contains("sub_"), "{file}: {f}"); // nor `nullsub_1`
            assert_ne!(f["noret"], true, "{file}: {f}");
        }
        let users = loc_fns(&e.rows(&format!("-d {file} xref to key_a -f 'kind = read'")));
        assert_eq!(users, ["when_on"], "{file}");
        if file != "linux_linked" {
            // the key in `theirs`: past its 8 bytes IDA has the next variable
            let of = |v: &str| loc_fns(&e.rows(&format!("-d {file} xref to {v}")));
            assert!(of("theirs").contains(&"traced".to_string()), "{file}");
            assert!(!of("others").contains(&"traced".to_string()), "{file}");
        }
        let said = e.run(&format!("-d {file} dec when_on")).err;
        assert!(said.contains("tests a static key"), "{file}: {said}");
        e.ok(&format!("-d {file} close"));
        let script = "import ida_hexrays, ida_name\nprint(ida_hexrays.decompile(ida_name.get_name_ea(-1, 'when_on')))";
        let c = e.ok(&["-d", file, "py", script]);
        assert!(
            c.contains("if ( key_a"),
            "{file}, a script's, in another process\n{c}"
        );
        keyed();
        e.ok(&format!("-d {file} open {file} --recover"));
        keyed();
        e.ok(&format!("-d {file} close --no-save"));
    }
    let rebase =
        "import ida_segment\nprint(ida_segment.rebase_program(0x100000, ida_segment.MSF_FIXONCE))";
    e.ok(&["-d", "linux_linked", "py", rebase]);
    has(&e.ok("-d linux_linked dec when_on"), &["if ( key_a != 0 )"]);
    has(&e.ok("-d linux_linked dec warned"), &["__WARN("]);
}

/// A kernel built without files and lines in its table of warnings.
#[test]
fn linuxs_terse_warnings() {
    let e = Env::new(&["linux_terse.o"]);
    assert_eq!(e.obj("open linux_terse.o --name k")["warnings"], 2);
    has(&e.ok("-d k dec warned"), &["__WARN(", "0xFFFFFFEA"]);
    lacks(&e.ok("-d k dec bug"), &["__WARN("]);
}

/// A kernel without its symbols: the warnings are read, and what isn't is
/// said.
#[test]
fn linuxs_tables_stripped() {
    let e = Env::new(&["linux_linked"]);
    let mut elf = std::fs::read(e.work().join("linux_linked")).unwrap();
    let word = |b: &[u8], at: usize, n: usize| {
        b[at..at + n]
            .iter()
            .rev()
            .fold(0usize, |v, x| v << 8 | usize::from(*x))
    };
    let (headers, count) = (word(&elf, 40, 8), word(&elf, 60, 2));
    let symbols = (0..count)
        .map(|i| headers + 64 * i + 4)
        .find(|&kind| word(&elf, kind, 4) == 2)
        .unwrap();
    elf[symbols] = 0; // SHT_SYMTAB no more
    std::fs::write(e.work().join("stripped"), elf).unwrap();
    let r = e.run("open stripped --name k -o json");
    has(&r.out, &["\"warnings\": 2"]);
    lacks(&r.out, &["static_keys"]);
    has(
        &r.err,
        &[
            "no symbol says where __jump_table is",
            "until you name `__fentry__` and `__x86_return_thunk`",
        ],
    );
    let told = || e.ok("-d k dec 0x10230");
    has(&told(), &["sub_10060("]); // behind the warning's call
    e.ok("-d k sym rename 0x1003f __fentry__");
    e.ok("-d k sym rename 0x10044 __x86_return_thunk");
    lacks(&e.run("-d k open --recover").err, &["until you name"]);
    has(&told(), &["(__int64 a1)", "return 0xFFFFFFDF"]);
}

/// variadic.c by GCC and clang: a kernel's functions with a variable number
/// of arguments have such a prototype, which decompiling them leaves, and
/// their callers' C each argument.
#[test]
fn linuxs_variadic_functions() {
    let e = Env::new(&["variadic_gcc.o", "variadic_clang.o"]);
    for by in ["gcc", "clang"] {
        let found = e.obj(&format!("open variadic_{by}.o --name {by}"));
        assert_eq!(found["variadic"], 5, "{found}");
        let c = |f: &str| e.ok(&format!("-d {by} dec {f}"));
        let sums = "(int)a1 + 1, (int)a1 + 2, (int)a1 + 3, (int)a1 + 4, (int)a1 + 5, (int)a1 + 6)";
        for _ in 0..2 {
            has(
                &c("calls"),
                &[
                    &format!(r#"log_1("%d %d %d %d %d %d %d\n", a1, {sums}"#),
                    "log_8(1, 2, 3, 4, 5, 6, ",
                ],
            );
            has(&c("log_1"), &["log_1(const char *a1, ...)"]);
            has(
                &c("log_3"),
                &["log_3(__int64 a1, __int64 a2, const char *a3, ...)"],
            );
            has(&c("log_8"), &["__int64 a8, ...)"]);
            has(
                &c("log_rarely"),
                &["log_rarely(__int64 a1, const char *a2, ...)"],
            );
            lacks(&c("keeps"), &["..."]);
        }
        has(&c("calls"), &["log_rarely(", r#", "%d\n", "#]);
        // a script's decompile leaves it too, and it is no work of a person's
        let script =
            "import ida_hexrays as h, ida_name as n\nh.decompile(n.get_name_ea(-1, 'log_1'))";
        e.ok(&["-d", by, "py", script]);
        has(&c("log_1"), &["log_1(const char *a1, ...)"]);
        lacks(&e.ok(&format!("-d {by} export")), &["log_1"]);
        // a person's prototype stays
        e.ok(&["-d", by, "type", "apply", "log_1", "int f(char *mine)"]);
        e.ok(&format!("-d {by} open variadic_{by}.o --recover"));
        has(&c("log_1"), &["(char *mine)"]);
    }
}

/// btf.c: a module's functions have the prototypes and types its kernel's
/// BTF completes, which `--btf` names.
#[test]
fn linuxs_own_types() {
    let e = Env::new(&[
        "btf_module.o",
        "btf_plain.o",
        "btf_kernel.btf",
        "btf_arm64.o",
        "btf_outside.o",
        "hello",
    ]);
    let r = e.run("open btf_module.o --name m");
    assert_eq!(r.code, 0, "{r:?}");
    has(
        &r.err,
        &[
            "its kernel (0.0.0-rda)",
            "`rda open btf_module.o --btf VMLINUX`",
        ],
    );
    lacks(&r.out, &["btf_types"]);
    has(&e.ok("dec card_depth"), &["card_depth(__int64"]);
    for (file, kernel, why) in [
        (
            "btf_module.o",
            "btf_arm64.o",
            "btf_module.o is a module of 0.0.0-rda, not of the one in",
        ),
        (
            "btf_outside.o",
            "btf_arm64.o",
            "btf_outside.o is a module of",
        ),
        (
            "btf_module.o",
            "btf_module.o",
            "has a module's BTF, not a kernel's",
        ),
        ("btf_module.o", "btf_plain.o", "has no BTF"),
        ("btf_module.o", "none", "--btf none: "),
        ("hello", "btf_kernel.btf", "hello is no Linux module"),
    ] {
        e.fails(&format!("open {file} --btf {kernel}"), 2, &[why]);
    }

    // on a database there is, where a person's prototype stays
    e.ok(&["type", "apply", "card_depth", "int f(char *mine)"]);
    let found = e.obj("open btf_module.o --btf btf_kernel.btf");
    assert_eq!(
        (&found["btf_types"], &found["btf_prototypes"]),
        (&json!(22), &json!(17)),
        "{found}"
    );
    assert!(
        e.obj("info")["btf"]
            .as_str()
            .unwrap()
            .ends_with("/btf_kernel.btf")
    );
    has(&e.ok("dec card_depth"), &["(char *mine)"]);
    has(
        &e.ok("dec card_start"),
        &[
            "int __fastcall card_start(struct own *o, u32 flags)",
            "->mode == 3",
            r#""%s: %d users", dev->name, dev->users.counter)"#,
            "o->count += dev->ops->start(dev, ",
            " | dev->minor)",
            "settle();",
            "device_wait(dev, dev->extra[2])",
        ],
    );
    // a structure of no size on a string leaves it one
    has(
        &e.ok("dec card_key"),
        &[r#"(struct key *)"no key, but a string""#],
    );
    has(&e.ok("str ls"), &["no key, but a string"]);
    // a member's uses: the kernel's functions that take the structure have no code here
    let o = e.run("xref to device.users");
    has(&o.out, &["card_start"]);
    assert_eq!(o.err, "", "{o:?}");
    // assembly's take what BTF doesn't say
    has(
        &e.ok("dec card_clear"),
        &[
            "(struct card *c, struct ticket *t)",
            "fill(c, 0, 0x50)",
            "t->meal == SERVED )",
            "mix(&c->dev.",
        ],
    );
    has(&e.ok("dec mix"), &["mix(_QWORD *a1, __int64 a2)"]);
    // each type as it is laid out, and by the name it has where the kernel has another of that
    has(
        &e.ok("type get device"),
        &[
            "unsigned __int32 mode : 5;",
            "volatile bool gone;",
            "enum wide wide;",
            "u32 extra[];",
        ],
    );
    has(
        &e.ok("type get queue"),
        &[
            "__fixed(0x80)",
            "__at(0x0008) struct device *owner;",
            "__at(0x0044) struct header",
        ],
    );
    has(
        &e.ok("type get header"),
        &["packed", "/* 0x1 */ u32 length;"],
    );
    has(
        &e.ok("type get ticket"),
        &["enum meal meal;", "/* 0x8 */ struct own *of;"],
    );
    has(&e.ok("type get ticket_2"), &["enum turn turn;"]);
    has(
        &e.ok("type get meal turn state wide"),
        &[
            "SERVED = 0x7,",
            "SERVED_2 = 0x2,",
            "BROKEN = -1,",
            "HIGH = 0x100000000LL,",
        ],
    );

    has(
        &e.ok("type get range"),
        &["__fixed(0x10)", "__at(0x0008) u32 till;"],
    );
    has(&e.ok("dec card_range"), &["card_range("]);
    has(&e.ok("dec card_each"), &["(struct own *o, range_fn *f)"]);
    // IDA takes the string before a call for what it passes, and makes that of it
    has(
        &e.ok("dec card_set"),
        &[
            r#"note("a card's count is set: %d\n", count);"#,
            r#"note("and it has a ticket\n");"#,
        ],
    );
    assert_eq!(e.rows("str ls ticket").len(), 1);
    // the kernel's `__fortify_panic` never returns, and nothing in the module says so
    has(
        &e.ok("dec card_name").replace(char::is_whitespace, ""),
        &["_fortify_panic(3,8,size);if(size==7)_fortify_panic(2,8,8);fill(o->dev->name,0,size);}"],
    );
    has(&e.ok("dec card_wait"), &[r#"note("the card waits\n");"#]);
    has(&e.ok("dec card_left"), &["return 9 - o->count;"]);

    // again: the same, and what a person changed since stays
    let types = e.rows("type ls").len();
    e.ok(&["type", "field", "queue", "0x60", "mine", "int"]);
    e.ok("open btf_module.o --recover");
    assert_eq!(e.rows("type ls").len(), types);
    has(&e.ok("type get queue"), &["__at(0x0060) int mine;"]);
    // a structure nothing defines, and those that point to it
    has(&e.ok("type get haunt"), &["struct ghost *by;"]);
    has(&e.ok("dec card_haunt"), &["device_haunt(h, h->by)"]);
    // the prototypes a person has named its types in keep them
    for f in ["card_clear", "card_set"] {
        e.ok(&["type", "apply", f, "int f(struct ticket *mine)"]);
    }
    e.ok("open btf_module.o --recover");
    has(&e.ok("type get ticket"), &["enum meal meal;"]);
    has(&e.ok("dec card_set"), &["(ticket *mine)"]);
    let work = e.ok("export");
    has(&work, &["'int(char *mine)'", "__at(0x0060) int mine;"]);
    assert_eq!(work.matches("type ").count(), 4, "{work}");
    let (kernel, away) = ("btf_kernel.btf", "away.btf");
    std::fs::rename(e.work().join(kernel), e.work().join(away)).unwrap();
    let r = e.run("open btf_module.o --recover");
    has(
        &r.err,
        &["btf_kernel.btf any more: what was read from there stays"],
    );
    has(&e.ok("dec card_start"), &["dev->users.counter"]);
    e.ok("close");

    // built outside its kernel's tree: the same
    let found = e.obj("open btf_outside.o --btf away.btf --name out");
    assert_eq!(
        (&found["btf_types"], &found["btf_prototypes"]),
        (&json!(22), &json!(18)),
        "{found}"
    );
    has(
        &e.ok("-d out dec card_start"),
        &["->users.counter);", "->ops->start("],
    );
}

/// Whose prototype one is, where rda's baseline doesn't say: in a database
/// made elsewhere, and of an import only data refers to. And which kernel is
/// read: a file that is another one now is not.
#[test]
fn linuxs_types_and_a_persons() {
    let e = Env::new(&[
        "btf_module.o",
        "btf_plain.o",
        "btf_kernel.btf",
        "btf_arm64.o",
        "hello",
    ]);
    let passes = "r = rda.recover.recorded(); [r.get('declined', False), list(r['passes'])]";
    // made in IDA's window: no rda there
    e.ok("open btf_module.o --name m --no-recover");
    let elsewhere = "
import ida_loader, ida_netnode, ida_typeinf, ida_name
def give(name, c):
    t = ida_typeinf.tinfo_t()
    ida_typeinf.parse_decl(t, None, c, ida_typeinf.PT_SIL)
    ida_typeinf.apply_tinfo(ida_name.get_name_ea(-1, name), t, ida_typeinf.TINFO_DEFINITE)
give('card_depth', 'int f(char *mine);')
give('device_wait', 'int f(char *my_device, int ms);')
for name in ('$ rda baseline', '$ rda', \"$ rda ida's\"):
    ida_netnode.netnode(name).kill()
ida_loader.save_database('theirs.i64', 0)";
    e.ok(&["py", elsewhere]);
    e.ok("close --no-save --force");
    for _ in 0..2 {
        e.ok("open theirs.i64 --recover --btf btf_kernel.btf");
        has(&e.ok("-d theirs.i64 dec card_depth"), &["(char *mine)"]);
        has(
            &e.ok("-d theirs.i64 dec card_start"),
            &["device_wait((char *)", "(struct own *o, u32 flags)"],
        );
    }
    e.ok("-d theirs.i64 close");

    // plain IDA by choice: a kernel's types alone don't ask for the other passes
    e.ok("open btf_module.o --fresh --no-recover");
    let found = e.obj("open btf_module.o --btf btf_kernel.btf");
    assert_eq!(found["btf_prototypes"], 18, "{found}");
    lacks(&e.ok("open btf_module.o"), &["functions_split"]);
    assert_eq!(e.ok(&["py", passes]).trim(), "[true,[\"btf\"]]");
    e.ok("close");

    // a file that is no kernel's, its binary gone: nothing to say
    e.ok("open hello");
    let alone = "import ida_loader; ida_loader.save_database('alone.i64', 0)";
    e.ok(&["-d", "hello", "py", alone]);
    e.ok("-d hello close");
    std::fs::remove_file(e.work().join("hello")).unwrap();
    e.ok("open alone.i64 --recover");
    e.ok("-d alone.i64 close");

    // of another kernel: the database there was is there again
    e.ok("open btf_module.o --fresh --btf btf_kernel.btf");
    e.ok("sym rename card_depth mine_now");
    e.ok("close");
    let wrong = "open btf_module.o --fresh --btf btf_arm64.o";
    e.fails(
        wrong,
        2,
        &[
            "is a module of 0.0.0-rda, not of",
            "the old database is back in its place",
        ],
    );
    has(&e.ok("sym ls mine_now"), &["mine_now"]);
    e.ok("close");

    // nothing in a module without types of its own tells its kernel's from another's
    let other = e.work().join("other.btf");
    std::fs::copy(e.work().join("btf_kernel.btf"), &other).unwrap();
    e.ok("open btf_plain.o --name p --btf other.btf");
    std::fs::copy(e.work().join("btf_arm64.o"), &other).unwrap();
    let r = e.run("-d p open --recover");
    has(
        &r.err,
        &["other.btf any more: what was read from there stays"],
    );
    e.fails(
        "-d p export --fresh",
        2,
        &["was read with isn't in", "--btf VMLINUX"],
    );
}

/// Types that can't be made: none is read, and a note says why.
#[test]
fn linuxs_types_broken() {
    let e = Env::new(&["btf_plain.o"]);
    // [1] a pointer to itself, [2] `[1] ()`, [3] `device_wait`, a function of [2]
    let types = [0, 2 << 24, 1, 0, 13 << 24, 1, 1, 12 << 24, 2];
    let names = b"\0device_wait\0";
    let size = 4 * types.len() as u32;
    let header = [0x1_eb9f, 24, 0, size, size, names.len() as u32];
    let mut btf: Vec<u8> = header
        .iter()
        .chain(&types)
        .flat_map(|w: &u32| w.to_le_bytes())
        .collect();
    btf.extend(names);
    std::fs::write(e.work().join("broken.btf"), btf).unwrap();
    let o = e.run("open btf_plain.o --btf broken.btf");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &["its BTF is broken, one of its types is part of itself: nothing of it was read"],
    );
    lacks(&o.out, &["btf_types", "passes_failed"]);
}

/// A structure IDA lays where there is none is taken back, but not what it
/// has laid inside that since: a variable of the file's.
#[test]
fn linuxs_types_in_the_wrong_place() {
    let e = Env::new(&["btf_module.o", "linux_linked"]);
    e.ok("open btf_module.o");
    let lay = r#"
import sys, ida_bytes, ida_nalt, ida_typeinf
rda = next(m for m in sys.modules if m.endswith(".recover"))[: -len(".recover")]
types, ida = sys.modules[rda + ".linuxtypes"], sys.modules[rda + ".ida"]
def is_string(ea):
    return ida_bytes.is_strlit(ida_bytes.get_flags(ea))
def lay(ea, text):
    t = ida_typeinf.tinfo_t()
    ida_typeinf.parse_decl(t, None, text, ida_typeinf.PT_SIL)
    ida_typeinf.apply_tinfo(ea, t, ida_typeinf.TINFO_DEFINITE)
at = [h for s in ida.segments() for h in ida.heads(s.start_ea, s.end_ea) if is_string(h)][:4]
sizes = [ida_bytes.get_item_size(ea) for ea in at]
was, types._variables = types._variables, lambda symbols: [(at[2], at[2] + 4)]
with types._misplaced(None):
    lay(at[0], "struct { char all[%d]; } wide;" % (at[3] - at[0]))
    print([is_string(ea) for ea in at])
    lay(at[2], "struct { int here; } variable;")
types._variables = was
print([is_string(ea) for ea in at], [ida_bytes.get_item_size(ea) == n for ea, n in zip(at, sizes)])
print(ida_bytes.is_struct(ida_bytes.get_flags(at[2])), ida_bytes.get_item_size(at[2]))
# one of no size is no variable's, before or after the one that is
ida_typeinf.idc_parse_types("struct none {}; struct one { int here; };", 0)
types._variables = lambda symbols: [(at[0], at[0] + 4), (at[1], at[1] + 4)]
with types._misplaced(None):
    lay(at[0], "struct none a;"), lay(at[0], "struct one b;")
    lay(at[1], "struct one a;"), lay(at[1], "struct none b;")
types._variables = was
def named(ea):
    t = ida_typeinf.tinfo_t()
    return ida_nalt.get_tinfo(t, ea) and str(t)
print([named(ea) for ea in at[:2]], [ida_bytes.get_item_size(ea) for ea in at[:2]])
"#;
    let o = e.ok(&["py", lay]);
    assert_eq!(
        o.trim().lines().collect::<Vec<_>>(),
        [
            "[False, False, False, True]",
            "[True, True, False, True] [True, True, False, True]",
            "True 4",
            "['one', 'one'] [4, 4]",
        ],
    );

    // a linked kernel's variables, those of `.bss` too, which the file has no bytes for
    e.ok("open linux_linked");
    let ours = r#"
import sys, ida_nalt, ida_name
rda = next(m for m in sys.modules if m.endswith(".recover"))[: -len(".recover")]
types, elf = sys.modules[rda + ".linuxtypes"], sys.modules[rda + ".elf"]
symbols = elf.symbols(open(ida_nalt.get_input_file_path(), "rb").read())
print([ida_name.get_name(a) for a, b in types._variables(symbols) if b - a == 4])
"#;
    let o = e.ok(&["-d", "linux_linked", "py", ours]);
    has(&o, &["'key_a'", "'key_b'", "'key_c'", "'key_d'"]);
}

/// A pass that ended halfway: the next knows the types there are for its own.
#[test]
fn linuxs_types_made_twice() {
    let e = Env::new(&["btf_module.o", "btf_kernel.btf"]);
    e.ok("open btf_module.o --no-recover");
    let half = r#"
import sys
rda = next(m for m in sys.modules if m.endswith(".recover"))[: -len(".recover")]
types = sys.modules[rda + ".linuxtypes"]
def ends(symbols):
    raise RuntimeError("halfway")
was, types._misplaced = types._misplaced, ends
types.name_kernel("btf_kernel.btf")
try:
    types.run()
except RuntimeError as e:
    print(e)
types._misplaced = was
"#;
    has(&e.ok(&["py", half]), &["halfway"]);
    has(&e.ok("type ls"), &["queue", "range_fn"]);
    let found = e.obj("open btf_module.o --recover --btf btf_kernel.btf");
    assert_eq!(found["btf_prototypes"], 18, "{found}");
    // but the module's own `ticket` beside the kernel's
    assert_eq!(col(&e.rows("type ls _2$"), "name"), ["ticket_2"]);
}

/// A module without types of its own has its kernel's functions', and a
/// kernel needs no other: for 32-bit x86 in the registers it passes them in.
#[test]
fn linuxs_types_alone() {
    let e = Env::new(&[
        "btf_plain.o",
        "btf_kernel.btf",
        "btf_arm64.o",
        "btf_i386.o",
        "btf_big.o",
    ]);
    let found = e.obj("open btf_plain.o --btf btf_kernel.btf");
    assert_eq!(found["btf_prototypes"], 7, "{found}");
    has(
        &e.ok("dec card_start"),
        &["->users.counter);", "->ops->start(", "device_wait("],
    );
    has(
        &e.ok("export --fresh"),
        &["nothing differs from the baseline"],
    );
    for (kernel, wait, length) in [
        (
            "arm64",
            "int __fastcall device_wait(struct device *dev, u32 ms)",
            "HIDWORD(add)",
        ),
        (
            "big",
            "int __fastcall device_wait(struct device *dev, u32 ms)",
            "HIDWORD(add)",
        ),
        (
            "i386",
            "device_wait@<eax>(struct device *dev@<eax>, u32 ms@<edx>)",
            "HIDWORD(add)",
        ),
    ] {
        let found = e.obj(&format!("open btf_{kernel}.o --name {kernel}"));
        assert_eq!(found["btf_prototypes"], 11, "{found}");
        let c = |f: &str| e.ok(&format!("-d {kernel} dec {f}"));
        let stack = if kernel == "i386" {
            "__cdecl"
        } else {
            "__fastcall"
        };
        has(
            &c("sys_wait"),
            &[&format!("{stack} sys_wait(struct device *dev)")],
        );
        has(&c("device_wait"), &[wait, "return dev->queue->depth + "]);
        has(&c("device_length"), &[length, "q->hot", "more"]);
        has(
            &c("device_print"),
            &["(struct device *dev, const char *text, ...)"],
        );
    }
    has(
        &e.ok("-d i386 dec device_length"),
        &[
            "(struct queue *q@<eax>, u64 add@<ecx:edx>, u32 more)",
            "+ more;",
        ],
    );
}

/// The same by clang for AArch64, without the SIMD registers: all but
/// `log_8`, which names eight and so keeps no register to tell it by.
#[test]
fn variadic_functions_without_simd() {
    let e = Env::new(&["variadic_aarch64.o"]);
    let found = e.obj("open variadic_aarch64.o --name v");
    assert_eq!(found["variadic"], 4, "{found}");
    let c = |f: &str| e.ok(&format!("-d v dec {f}"));
    for _ in 0..2 {
        has(
            &c("calls"),
            &[
                r#"log_1("%d %d %d %d %d %d %d\n", a1, a1 + 1, a1 + 2, a1 + 3, a1 + 4, a1 + 5, a1 + 6)"#,
                r#", "%d\n", a1 + 7)"#,
                r#", "%d %d %d\n", a1 + 8, a1 + 9, "#,
            ],
        );
        has(
            &c("log_1"),
            &["log_1(const char *a1, ...)", "va_start(va, a1)"],
        );
        has(&c("log_rarely"), &["(__int64 a1, const char *a2, ...)"]);
        has(
            &c("log_above"),
            &["(__int64 a1, __int64 a2, const char *a3, ...)"],
        );
        lacks(&c("keeps"), &["..."]);
    }
}

/// outlined.c, stripped: the C of the functions a compiler outlined code
/// from has it in place, the registers it saves and the stack it moves too.
/// Whole functions as short stay, and so does a part that jumps back to the
/// start of the one that calls it.
#[test]
fn code_a_compiler_outlined() {
    let e = Env::new(&["outlined"]);
    let found = e.obj("open outlined");
    assert_eq!(found["outlined"], 13, "{found}");
    let mut first = String::new();
    for _ in 0..2 {
        has(&e.ok("dec twice"), &["return sub_10638(a1, a1);"]);
        has(&e.ok("dec sub_10814"), &["sub_10C2C(a1 + 0x18)"]);
        let c = e.ok("dec keep");
        has(
            &c,
            &[
                "keep(__int64 a1, __int64 a2, __int64 a3, __int64 a4)\n",
                " > limit || ",
                "++tried[",
                "[4];\n",      // `room`, on a stack that is where it is
                "      exit(", // behind the return, whose part moved it back
                "sub_10638(",
                " * a4)",
            ],
        );
        lacks(&c, &["sub_10B", "sub_10C", "sp value"]);
        assert_eq!(c.matches("get(").count(), 3, "{c}");
        // what follows a call through a pointer, which a part jumps to
        let post = e.ok("dec post");
        has(&post, &["a1[5] = ", "a1[6] = (*(", "return get("]);
        assert_eq!(post.matches("*a1 + 0x18LL").count(), 2, "{post}");
        has(&e.ok("dec tell_more"), &["return a1[5] + (*("]);
        let peeks = e.ok("dec peeks"); // whole functions, a jump to a part each
        has(
            &peeks,
            &["peek(a1, 1)", "j_peek_0(a1, 2)", "peek_most(a1, 3)"],
        );
        // IDA reads the code anew, and the passes run again: it stays so
        e.ok(&[
            "py",
            "ida_funcs.reanalyze_function_ea(resolve('keep')); ida_auto.auto_wait()",
        ]);
        assert_eq!(e.obj("open outlined --recover")["outlined"], 13);
        assert!(first.is_empty() || first == c, "{first}\n{c}");
        first = c;
    }
    let part = e.run("dec sub_10B48");
    has(&part.err, &["sub_10B48 is code the compiler outlined"]);
    // a person's mark stays; one the pass made and wouldn't now goes
    let mark = "import ida_netnode; ida_funcs.set_func_flag(0x10638, ida_funcs.FUNC_OUTLINE, True)";
    for (more, there) in [
        ("", true),
        ("; ida_netnode.netnode('$ rda').delblob(0, 'O')", false),
    ] {
        e.ok(&["py", &format!("{mark}{more}")]);
        assert_eq!(e.obj("open outlined --recover")["outlined"], 13);
        let marked = "bool(ida_funcs.get_func(0x10638).flags & ida_funcs.FUNC_OUTLINE)";
        has(
            &e.ok(&["py", marked]),
            &[if there { "true" } else { "false" }],
        );
    }
    has(&e.ok("dec twice"), &["return sub_10638(a1, a1);"]);
}

/// outlined_once.s: a part called once, one that passes on an address in its
/// caller's stack, and one between them that could be a function; and what
/// looks like one and is none.
#[test]
fn code_a_compiler_outlined_once() {
    let e = Env::new(&["outlined_once"]);
    let found = e.obj("open outlined_once");
    assert_eq!(found["outlined"], 3, "{found}");
    let one = e.ok("dec one");
    has(&one, &["get(a1, a1[1])", "get(&v3, 0x10)"]);
    let two = e.ok("dec two");
    has(&two, &["put(1, result)", "get(&v4, 0x10)", "put(1, v3)"]);
    // the C of what jumps to a gate lacks the number it leaves for it: that
    // there are two shows only where they are called
    let used = e.ok("dec use");
    has(&used, &["sub_104C0", "sub_104C8"]);
    lacks(&used, &["gate"]);
    has(&e.ok("dec next"), &["sub_104F4"]);
}

/// IDA marks them itself in a Mach-O, by their names, and cuts the C off
/// where one jumps to a function of another file, which it has none of.
#[test]
fn code_a_mach_o_outlined() {
    let e = Env::new(&["outlined_macho.o"]);
    e.ok("open outlined_macho.o");
    let c = e.ok("dec _keep");
    has(
        &c,
        &[
            "while (",
            " = add(",
            "tried +",
            "return ",
            "OUTLINED_FUNCTION_",
        ],
    );
    e.ok("dec _again"); // which calls itself through one
}

/// What saves the registers of several functions and gives them back has
/// names of its own (`OUTLINED_FUNCTION_PROLOG_…`).
#[test]
fn outlined_prologs() {
    let e = Env::new(&["outlined_prologs.o"]);
    assert_eq!(e.obj("open outlined_prologs.o")["outlined"], 20);
    let c = e.ok("dec keep");
    has(
        &c,
        &["keep(__int64 a1, __int64 a2, __int64 a3, __int64 a4)\n"],
    );
    lacks(&c, &["OUTLINED", "sp value"]);
}

/// logs.c by GCC and clang: a caller's C has its own parameters alone before
/// the function with a variable number of arguments it calls was decompiled,
/// and so has its caller's; also where Hex-Rays saved others before.
#[test]
fn a_programs_variadic_functions() {
    let e = Env::new(&["logs_gcc.so", "logs_clang.so"]);
    for (by, enter) in [("gcc", "sub_1250"), ("clang", "sub_1290")] {
        let c = |db: &str, f: &str| e.ok(&format!("-d {db} dec {f}"));
        let right = |db: &str| {
            has(&c(db, ".log_to"), &["log_to(", ", ...)\n{"]); // its stub, which they call
            has(
                &c(db, "copies"),
                &[" a1, ", " a2)\n{", "reads(a1, 1", "a2, 2)"],
            );
            has(
                &c(db, "reads"),
                &[" a1, ", " a2)\n{", r#"("%s: at %d\n", a1, a2)"#],
            );
            has(&c(db, "opens"), &[" *a1)\n{", r#""%s: not there\n", a1)"#]);
            has(&c(db, "says"), &[" *a1)\n{", r#""%s\n", a1)"#]);
            has(&c(db, "log_to"), &[" a1, const char *a2, ...)"]);
            let own = e.run(&format!("-d {db} dec {enter}"));
            if by == "gcc" {
                has(&own.out, &[" a3)\n{", "0x80000u, a3)"]);
                has(&own.err, &["after the first 2, and its callers' C"]);
            } else {
                has(&own.out, &["(__int64 a1, __int64 a2, ...)", "va_arg("]);
            }
            has(&c(db, "copies"), &[&format!("{enter}((__int64)a2, 2)")]);
            lacks(&e.ok(&format!("-d {db} export")), &["log_to", enter]);
        };
        let file = format!("logs_{by}.so");
        let found = e.obj(&format!("open {file} --name {by}"));
        assert_eq!(found["variadic"], 3, "{found}");
        right(by);
        // again, with the C of all of them kept
        e.ok(&format!("-d {by} open {file} --recover"));
        right(by);
        e.ok(&format!("-d {by} close"));
        let old = format!("{by}-old");
        e.ok(&format!("open {file} --name {old} --fresh --no-recover"));
        for f in [".log_to", "opens", "says", "reads", "copies", "log_to"] {
            c(&old, f);
        }
        let found = e.obj(&format!("-d {old} open {file} --recover"));
        assert_eq!(found["variadic"], 3, "{found}");
        right(&old);
    }
}

/// A parameter with another name leaves the `...` of one like `open`, whose
/// own C has a third: but for that third, which is said.
#[test]
fn a_parameter_before_the_dots() {
    let e = Env::new(&["logs_gcc.so"]);
    e.obj("open logs_gcc.so");
    e.ok("lvar rename sub_1250 a1 name");
    let own = e.run("dec sub_1250");
    has(&own.out, &["sub_1250(__int64 name, __int64 a2, ...)"]);
    has(&own.err, &["an argument it doesn't name from its register"]);
    has(&e.ok("dec copies"), &["sub_1250(a2, 2)"]);
    has(
        &e.ok("export"),
        &["'__int64(__int64 name, __int64 a2, ...)'"],
    );
    e.ok("undo");
    has(&e.ok("dec sub_1250"), &[" a1, int a2, unsigned int a3)"]);
    let o = e.run("lvar rename sub_1250 a3 mode");
    has(&o.err, &["of which it names 2: ", "pass it 3, always"]);
}

/// mixed.c by GCC, for AVX too, by clang, without optimising too, and for
/// AArch64: what a function names before its `...` in SSE or SIMD registers,
/// and one that only jumps lead to. A search's callers have each argument.
#[test]
fn doubles_before_the_dots() {
    let files = [
        "mixed_gcc.so",
        "mixed_avx.so",
        "mixed_clang.so",
        "mixed_plain.so",
        "mixed_arm64.o",
    ];
    let e = Env::new(&files);
    for file in files {
        let by = file.split('.').next().unwrap();
        let found = e.obj(&format!("open {file} --name {by}"));
        assert_eq!(found["variadic"], 4, "{file}: {found}");
        for (f, wants) in [
            (
                "brighten",
                ["(__int64 a1, __int64 a2)", "(a1, a2, 1.5, 20.0, 0)"],
            ),
            ("both", [" a3)\n", ", 0.5, 0.0, \"depth\", 8, 0)"]),
            ("report", [" a1)\n", "(\"%s: %d\\n\", 0.25, a1, 3)"]),
            ("reports", [" a1, int a2)\n", "report(a1)"]),
            ("adds", [" a1, unsigned int a2)\n", "total(2, 2.0, a1, a2)"]),
            ("total", ["double a2, ...)", " * "]),
            ("warns", ["a1)\n", "\"%s: hm\\n\", a1)"]),
            ("warns_of", [" a2)\n", "\"%s: %d\\n\", a1, a2)"]),
        ] {
            has(&e.ok(&format!("-d {by} dec {f}")), &wants);
        }
        lacks(&e.ok(&format!("-d {by} export")), &["type apply"]);
        e.ok(&format!("-d {by} close"));
    }
}

/// Data a person typed where a static key jumps stays, and it is said.
#[test]
fn linuxs_tables_leave_a_persons() {
    let e = Env::new(&["linux_x86_64.o"]);
    e.ok("open linux_x86_64.o --name k --no-recover");
    let data = "import ida_bytes as b\nprint(b.del_items(0x28, 0, 5), b.create_data(0x28, b.FF_BYTE, 4, -1))";
    e.ok(&["-d", "k", "py", data]);
    e.ok("-d k type apply 0x28 'char[4]'");
    let r = e.run("-d k open linux_x86_64.o --recover");
    has(
        &r.err,
        &["1 of the 6 static keys in __jump_table aren't read"],
    );
    let data = "import ida_bytes as b\nprint(b.is_data(b.get_flags(0x28)), b.get_item_size(0x28))";
    has(&e.ok(&["-d", "k", "py", data]), &["True 4"]);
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

/// A call Hex-Rays leaves out of the C is told, however short its block.
#[test]
fn a_call_the_c_leaves_out() {
    let e = Env::new(&["masks.o"]);
    e.obj("open masks.o");
    let o = e.run("dec drops");
    has(&o.out, &["by_and("]);
    assert!(!o.err.contains("doesn't show"), "{o:?}");
    // a prototype without its argument: nothing can set the flag
    e.ok("type apply by_none 'void f(void)'");
    let o = e.run("dec drops");
    assert!(!o.out.contains("by_and("), "{o:?}");
    has(
        &o.err,
        &[
            "drops calls by_and at 000001dc, which its C doesn't show: Hex-Rays took the call for unreachable or \
           for an operation; \
           `rda dis 000001dc -C 8` reads it",
        ],
    );
    // what Hex-Rays prints in a form of its own: a message, a stack check
    for (old, new) in [
        ("by_and", "_objc_msgSend$length"),
        ("_objc_msgSend$length", "j____stack_chk_fail_0"),
    ] {
        e.ok(&[
            "py",
            &format!("import ida_name; ida_name.set_name(rda.target.resolve('{old}'), '{new}')"),
        ]);
        let o = e.run("dec drops");
        assert!(!o.err.contains("doesn't show"), "{new}: {o:?}");
    }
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

/// A call through an address-diversified pointer slot (`LDR X16, [X17]`,
/// `BLRAA X16, X17`), as a dyld cache's code makes to other images.
#[test]
fn calls_through_a_pointer_slot() {
    let e = Env::new(&["slots.o"]);
    e.obj("open slots.o");
    // the stack probe, in an image nothing maps (the imports pass's
    // `ext_…`): named by its slot, typed as the probe (its size in X9,
    // spoiling X16 and X17), and the function calling it keeps its
    // arguments; the other slot's call gets a reference to its target
    has(
        &e.ok("dec _big"),
        &[
            "__int64 __fastcall big(int a1, int a2)\n{\n  thread_chkstk_darwin(0x1030u);\n  return target(a1, a2);\n}",
        ],
    );
    assert_eq!(
        col(&e.rows("cg callees _big"), "name call_site"),
        ["_thread_chkstk_darwin 00000020", "target 00000038"]
    );
    assert_eq!(
        col(&e.rows("xref to target"), "loc kind"),
        ["_big+0x30 call", "_target_slot offset"]
    );
    // each slot typed as its target
    assert_eq!(
        e.ok(r#"py "[idc.get_type(resolve(n)) for n in ('_thread_chkstk_darwin_ptr', '_target_slot')]" -o json"#)
            .split_whitespace()
            .collect::<String>(),
        r#"["void(__usercall__spoils<X16,X17>*)(unsigned__int64size@<X9>)","__int64(__fastcall*)(int,int)"]"#
    );
}

#[test]
fn patch_asm() {
    // AArch64: a target named as `dis` prints it, IDA's @PAGE
    // and @PAGEOFF, pointer authentication; one write to undo
    let e = Env::new(&["tree.o", "hello", "btf_i386.o", "shapes", "driver.o"]);
    e.obj("open tree.o");
    let p = e.obj(
        "patch asm _enable 'PACIBSP; BL _rd; CBZ W0, _start\nADRP X8, #_start@PAGE; ADD X8, X8, #_reset@PAGEOFF; RETAB'",
    );
    assert_eq!(p["size"], 24);
    // IDA may show the pair as its ADRL macro
    has(
        p["code"].as_str().unwrap(),
        &["PACIBSP; BL _rd; CBZ W0, _start; ", "_reset", "; RETAB"],
    );
    assert_eq!(
        col(&e.rows("xref to _rd"), "loc kind")[0],
        "_enable+0x4 call"
    );
    e.ok("undo");
    has(&e.ok("dis _enable -n 1"), &["STP"]);
    // what it can't assemble, by the instruction
    for (code, says) in [
        (
            "NOP; BOGUS X0",
            "patch asm: `BOGUS X0`: unrecognized instruction mnemonic (llvm-mc",
        ),
        ("LDR X0, =0x10", "a literal pool needs room"),
        (
            "BL no_such_fn",
            "patch asm: `BL no_such_fn`: no address or name matches",
        ),
    ] {
        e.fails(&["patch", "asm", "_enable", code], 2, &[says]);
    }
    assert!(e.rows("patch ls").is_empty());
    // x86: an instruction left half written is NOPs
    e.obj("open hello");
    let p = e.obj("-d hello patch asm main+4 'xor eax, eax'");
    assert_eq!(pick(&p, "now padded"), "31c09090 2");
    has(
        &e.ok("-d hello dis main+4 -n 4"),
        &["xor     eax, eax", "nop", "mov     esi, 0x15"],
    );
    e.ok("-d hello undo");
    let asm = |alias: &str, at: &str, code: &str| {
        let p = e.obj(&["-d", alias, "patch", "asm", at, code]);
        e.ok(&["-d", alias, "undo"]);
        let now = p["now"].as_str().unwrap();
        let made = now.len() - 2 * usize::try_from(p["padded"].as_u64().unwrap_or(0)).unwrap();
        format!("{} {}", &now[..made], p["code"].as_str().unwrap())
    };
    for (code, bytes) in [
        ("mov rax, 1", "48c7c001000000"),
        (
            "mov r9, [r9+rcx*8+0x10]; push r12; retn",
            "4d8b4cc9104154c3",
        ),
        ("inc eax", "ffc0"),
        ("call compute; mov eax, [r9]", "e8c4ffffff418b01"),
        ("jmp short main", "ebfe"),
        ("lock cmpxchg [rdi], edx; rep movsb", "f00fb117f3a4"),
        ("hnt jz short main; ht jz short main", "2e74fd3e74fa"),
    ] {
        assert_eq!(asm("hello", "main", code), format!("{bytes} {code}"));
    }
    for (code, made) in [
        ("mov eax, 10h", "b810000000 mov eax, 0x10"),
        ("mov eax, 010", "b80a000000 mov eax, 0xa"), // no octal
        ("mov eax, -1", "b8ffffffff mov eax, 0xffffffff"),
        ("nop; jmp $", "90ebfe nop; jmp short loc_4011A2"),
        ("jmp $+010", "eb08 jmp short near ptr loc_4011A9+2"),
        ("pushf; bnd retn", "669cf2c3 pushf; bnd retn"),
        ("db 90h, 0c3h", "90c3 nop; retn"),
        // an address as rda prints it
        ("mov edi, 00401136", "bf36114000 mov edi, offset add"),
    ] {
        assert_eq!(asm("hello", "main", code), made);
    }
    for (code, says) in [
        ("jmp nowhere_fn", "no address or name matches 'nowhere_fn'"),
        (
            "mov eax, [00001136]",
            "00001136 looks like an address, and the database has none such",
        ),
        ("mov [rax], 1", "how wide is the memory? `dword ptr`"),
        ("bogus eax", "invalid instruction mnemonic 'bogus' (llvm-mc"),
    ] {
        let says = format!("patch asm: `{code}`: {says}");
        e.fails(&["-d", "hello", "patch", "asm", "main", code], 2, &[&says]);
    }
    // 32-bit code: `[eax+34h]` is no `[eax+4]`, `inc eax` one byte
    e.obj("open btf_i386.o");
    let code = "inc eax; mov eax, [eax+0x34]; push es; retn";
    assert_eq!(
        asm("btf_i386", "device_errors", code),
        format!("408b403406c3 {code}")
    );
    // what `dis` prints is what it takes: the same bytes again
    for (alias, of) in [("hello", "main"), ("btf_i386", "device_print")] {
        for r in e.rows(&format!("-d {alias} dis {of} -o jsonl")) {
            let ops: Vec<_> = r["operands"].as_array().unwrap().iter().collect();
            let ops: Vec<_> = ops.iter().map(|o| o.as_str().unwrap()).collect();
            let prefix = r["prefix"].as_str().unwrap_or("");
            let code = format!(
                "{prefix} {} {}",
                r["mnemonic"].as_str().unwrap(),
                ops.join(", ")
            );
            let now = asm(alias, r["address"].as_str().unwrap(), &code);
            assert_eq!(now.split(' ').next(), r["bytes"].as_str(), "{code}");
        }
    }
    // an object file has it where the linker writes it
    assert_eq!(
        asm("btf_i386.o", "080000c7", "mov ds:port, eax"),
        "a30c010008 mov ds:port, eax"
    );
    let moved = "mov ds:port, ecx"; // its address is a byte further on
    e.fails(
        &["-d", "btf_i386.o", "patch", "asm", "080000c7", moved],
        2,
        &["the linker writes an address at 080000c8"],
    );
    // what another file has: its stub here, or no address to write
    e.obj("open shapes");
    let throws = "call std::__throw_logic_error(char const*)";
    assert_eq!(
        asm("shapes", "0x233b", throws),
        format!("e890fdffff {throws}")
    );
    e.fails(
        &[
            "-d",
            "shapes",
            "patch",
            "asm",
            "main",
            "call __cxa_finalize",
        ],
        2,
        &[
            "__cxa_finalize is in another file, and this one has no stub of it",
            "its pointer is __cxa_finalize_ptr",
        ],
    );
    // this calls it through its pointer
    let start = "call __libc_start_main";
    e.fails(
        &["-d", "hello", "patch", "asm", "0040105f", start],
        2,
        &["this one has no stub of it"],
    );
    // a kext's calls of the kernel go to where that is
    e.obj("open driver.o");
    assert_eq!(
        asm("driver.o", "00000004", "BL ext_1000"),
        "ff030094 BL ext_1000"
    );
    // C++ names as `dis` has them
    let new = "call operator new(ulong)";
    assert_eq!(asm("shapes", "0x2426", new), format!("e8e5fcffff {new}"));
    let dispose = "call std::string::_M_dispose(void)";
    assert_eq!(
        asm("shapes", "0x227b", dispose),
        format!("e8d0feffff {dispose}")
    );
    // a name that is this one's whole, before one that is short for another's
    let (whole, short) = (
        "_ZN3Dev4initERKSs",
        "_ZN3Dev4initERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE",
    );
    e.ok(&["-d", "shapes", "sym", "rename", "0x2426", short]);
    e.ok(&["-d", "shapes", "sym", "rename", "0x227b", whole]);
    let at = e.rows("-d shapes addr 'Dev::init(std::string const&)'");
    assert_eq!(col(&at, "address"), ["0000227b"], "{at:?}");
    // 16-bit code, a DOS program: LLVM writes 32-bit instructions
    let mut dos = vec![0; 32];
    dos[..10].copy_from_slice(b"MZ\x2d\0\x01\0\0\0\x02\0");
    dos[12] = 0xff;
    dos.extend(b"\xb8\0\0\xe8\x04\0\xb4\x4c\xcd\x21\x33\xc0\xc3");
    std::fs::write(e.work().join("dos.exe"), dos).unwrap();
    e.obj("open dos.exe");
    e.fails("-d dos.exe patch asm start ret", 2, &["no 16-bit code"]);
}

#[test]
fn refs_tree() {
    let e = Env::new(&["tree.o"]);
    e.obj("open tree.o");
    let fields = "function depth kind expr value cond";
    // each row says what it runs under; a system register is a row
    let rows = e.rows("fn mem start");
    assert_eq!(
        col(&rows, "kind expr cond"),
        [
            "load a1+0x10 if ((a2 & 1) != 0)",
            "load a1+0x10 if (a2 >> 4 >= 1); do while (v6 != v5)",
            "load a1+0x10 do while ((result & 1) == 0)",
        ]
    );
    // two calls deep, in the C's order, each callee's rows at its call:
    // what the caller passes put in for a parameter when it is known (a
    // constant, the caller's own parameter), the callee's name when not
    // (wr's offset a2: start's local v5); a call in a loop's condition
    // puts the loop in the callee's cond (a poll)
    let w = "*(a1+0x10)";
    assert_eq!(
        col(&e.rows("fn mem start --depth 2"), fields),
        [
            "_enable 1 load a1+0x10 - -".to_string(),
            format!("_wr 2 store {w}+0x8114 1 -"),
            "_enable 1 store CPM_PWRDN_CTL 1 -".into(),
            "_start 0 load a1+0x10 - if ((a2 & 1) != 0)".into(),
            format!("_wr 1 store {w}+0x8118 a2 if ((a2 & 1) != 0)"),
            "_start 0 load a1+0x10 - if (a2 >> 4 >= 1); do while (v6 != v5)".into(),
            format!("_wr 1 store {w}+0x100+a2 0 if (a2 >> 4 >= 1); do while (v6 != v5)"),
            "_start 0 load a1+0x10 - do while ((result & 1) == 0)".into(),
            format!("_rd 1 load {w}+0x811c - do while ((result & 1) == 0)"),
        ]
    );
    // a local set to one constant or another (Hex-Rays puts in one
    // constant itself): put in as both, down the tree
    assert_eq!(
        col(
            &e.rows("fn mem reset --depth 2"),
            "function depth expr value"
        ),
        [
            "_enable 1 a1+0x10 -",
            "_wr 2 *(a1+0x10)+0x8114 0x1f or 0x3f",
            "_enable 1 CPM_PWRDN_CTL 0x1f or 0x3f",
            "_reset 0 a1+0x10 -",
            "_wr 1 *(a1+0x10)+0x8200 0x1f or 0x3f",
        ]
    );
    // one deep stops at enable's call of wr; an accessor's calls are rows
    // with their arguments, and aren't followed
    let o = e.run("fn mem start --depth 2");
    assert!(!o.err.contains("not followed"), "{o:?}");
    let via = e.rows("fn mem start --depth 1 --via rd");
    assert_eq!(
        col(&via, "function kind expr")[..3],
        [
            "_enable load a1+0x10",
            "_enable store CPM_PWRDN_CTL",
            "_start load a1+0x10",
        ]
    );
    assert_eq!(
        col(&via, fields).last().map(String::as_str),
        Some("_start 0 call rd(*(a1+0x10), 0x811C) - do while ((result & 1) == 0)")
    );
    assert!(!col(&via, "function").contains(&"_rd".to_string()));
    e.fails("dec start --depth 1", 2, &["rda fn mem FUNC --depth N"]);
    // in slices, the walk goes on where the last left it: one function
    // decompiled a slice (a slice of no time), the tree whole
    let sliced = "import importlib
m = lambda n: importlib.import_module(rda.__name__ + '.' + n)
t, c = m('reftree'), m('ctx').current()
roots = [m('target').function('start')]
t._fns.clear()
c.slice = 0
k, got = 0, t.prepare(roots, 2, {}, True)
while isinstance(got, str) and k < 50:
    k, got = k + 1, t.prepare(roots, 2, {}, False)
c.slice = 1e9
(k, got == t.prepare(roots, 2, {}, True), len(got))";
    assert_eq!(e.ok(&["py", sliced]).trim(), "[3,true,4]");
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

#[test]
fn call_arguments() {
    let e = Env::new(&["calls"]);
    e.obj("open calls");
    let args = "arg0 arg1 arg2";
    // as the decompiler shows them: a constant, a string, a local set to one
    // constant or another (both), an expression, a parameter passed on; one
    // function decompiled a slice (the slice's time always up)
    e.ok("py 'C = rda.ctx.Call; C.real_over = C.over; C.over = lambda self: True; 1'");
    let r = e.rows("find calls trace --args");
    e.ok("py 'C = rda.ctx.Call; C.over = C.real_over; 1'");
    // a search for a place's address out of time indexing (here never
    // done): its references answer at once
    e.ok("py 'X = rda.codeindex; X.real_build = X.build; X.build = lambda sps, need: \"indexing\"; 1'");
    let at = e.obj("fn get trace")["address"]
        .as_str()
        .unwrap()
        .to_string();
    e.fails(
        &*format!("--timeout 2 find insn {at}"),
        1,
        &[&format!(
            "find insn stopped after 2 s, indexing (`rda xref to {at}` lists its uses at once)"
        )],
    );
    let o = e.fails("--timeout 2 find insn 'call trace'", 1, &["indexing"]);
    assert!(!o.contains("xref to"), "{o}");
    // the index goes on building in the background, until it is done
    has(
        &o,
        &[
            "tip: it goes on in the background (pid ",
            "; `rda status` shows it, `kill ",
        ],
    );
    let building = |e: &Env| -> Vec<String> {
        e.rows("status")
            .iter()
            .filter_map(|r| r["building"].as_str().map(str::to_string))
            .collect()
    };
    assert!(
        building(&e)
            .iter()
            .any(|b| b.starts_with("find insn: indexing")),
        "{:?}",
        building(&e)
    );
    // the same command again goes on with that build: no second one
    let pid = |o: &str| {
        o.split("in the background (pid ")
            .nth(1)
            .and_then(|s| s.split([',', ';']).next())
            .map(str::to_string)
    };
    let again = e.fails("--timeout 2 find insn 'call trace'", 1, &["indexing"]);
    assert!(pid(&o).is_some() && pid(&again) == pid(&o), "{o}\n{again}");
    // so does another pattern: the index is the same
    let other = e.fails("--timeout 2 find insn 'call relay'", 1, &["indexing"]);
    assert!(pid(&other) == pid(&o), "{o}\n{other}");
    assert_eq!(building(&e).len(), 1, "{:?}", building(&e));
    e.ok("py 'X = rda.codeindex; X.build = X.real_build; 1'");
    let t0 = std::time::Instant::now();
    while !building(&e).is_empty() {
        assert!(t0.elapsed().as_secs() < 30, "{:?}", building(&e));
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert_eq!(
        col(&r, "loc"),
        ["ring+0x1f", "ring+0x4b", "ring+0x6a", "relay+0x1c"]
    );
    assert_eq!(pick(&r[0], args), r#"0x2b 0x0 "ring""#);
    // trace's prototype is read from its own code first: Hex-Rays then
    // copies the call into both branches, each with its constants (the
    // else's `up` is 0), and the call's arguments are both copies'
    assert_eq!(
        pick(&r[1], args),
        r#"["0x904","0x905"] ["0x0","a1"] "door""#
    );
    assert_eq!(pick(&r[2], "arg1"), "3 * a1 + 1");
    assert_eq!(pick(&r[3], "arg0 arg1"), "a1 0x1");
    // a filter matches any of a field's values; one on the function scopes
    // the decompiling; no arguments without --args
    let one = e.rows("find calls trace --args -f 'arg0 = 0x905'");
    assert_eq!(col(&one, "loc"), ["ring+0x4b"]);
    let scoped = e.rows("find calls trace --args -f 'function ~ rel'");
    assert_eq!(col(&scoped, "loc"), ["relay+0x1c"]);
    assert!(e.rows("find calls trace")[0].get("arg0").is_none());

    // a prototype given says the same
    e.ok("type apply trace 'void (int id, int arg, const char *what)'");
    let r = e.rows("find calls trace --args");
    assert_eq!(
        pick(&r[1], "arg0 arg1"),
        r#"["0x904","0x905"] ["0x0","a1"]"#
    );

    // a function Hex-Rays cannot decompile: the register tracker's constants
    e.ok("type apply trace 'void (int a, int b, const char *c, int d, int e, int f, int g, int h, int i, int j)'");
    let o = e.run("find calls trace --args -f 'function = relay'");
    has(&o.err, &["relay: call analysis failed", "register tracker"]);
    assert_eq!(pick(&jsonl(&o.out)[0], args), r#"- 0x1 "relay""#);
    // find c names the functions it could not search by why: here a call
    // whose callee's prototype doesn't fit, so the fix; imports have no C
    let o = e.run("find c trace");
    has(
        &o.err,
        &[
            "1 function was not searched: Hex-Rays cannot match its call of trace with trace's prototype",
            "`rda type apply trace ",
            "brings it back): relay\n",
        ],
    );
    assert!(!o.err.contains("printf"), "{}", o.err);
    // nor does a comparison leave it out, without C on both sides
    let d = e.rows("diff fn main main --depth 1");
    assert_eq!(col(&d, "name status"), ["relay no C"]);
    // two causes (ring's C dropped, and given up on in its time before):
    // one line says both, the most first; -v names each function
    e.ok(r#"py "import ida_name; f = ida_name.get_name_ea(0xFFFFFFFFFFFFFFFF, 'ring'); rda.ctext._cache['lines'].pop(f); D = rda.decomp; D.forget(); D._current_gave_up(); D._gave_up[f] = 10**9; 1""#);
    let o = e.run("find c trace");
    has(
        &o.err,
        &[
            "[rda] 2 functions were not searched: 1 at calls Hex-Rays cannot match with the prototype of the function called: trace (1) (the right one, as `rda type apply F 'int f(int a, ...)'`, brings them back); 1 Hex-Rays gave up on in the time each had, 60 s at most; -v names each\n",
        ],
    );
    assert_eq!(o.err.matches("not searched").count(), 1, "{}", o.err);
    has(
        &e.run("-v find c trace").err,
        &[
            "1 function was not searched: Hex-Rays cannot match its call of trace with trace's prototype",
            "brings it back): relay\n",
            "1 function was not searched: Hex-Rays gave up in the time it had, 60 s at most",
            "gives one longer): ring\n",
        ],
    );
    e.ok("py 'rda.decomp._gave_up.clear(); 1'");
    e.ok("undo -n 2");

    // Hex-Rays out of the command's time (here 1 ms): it stops, rather than
    // run on past a failed command; the register tracker's constants (one
    // per path into the call), then the C once a command has longer
    e.ok("py 'D = rda.decomp; D.real_budget = D._budget; D._budget = lambda: 1; D.forget(); 1'");
    e.fails(
        "dec relay",
        1,
        &["relay: Hex-Rays gave up after", "`--timeout SECONDS`"],
    );
    // asked again with no longer, it says so at once; --at names the
    // instructions there
    e.fails(
        "dec relay --at relay+0x1c",
        1,
        &[
            "relay: Hex-Rays gave up after 0 s already, and this command has hardly longer",
            "`rda dis relay+0x1c -C 8` reads the instructions there at once",
        ],
    );
    let o = e.run("find calls trace --args");
    has(
        &o.err,
        &[
            "relay: Hex-Rays gave up",
            "`--timeout SECONDS` gives Hex-Rays up to 60 s a function (`rda dec F --timeout SECONDS`, longer)",
        ],
    );
    assert_eq!(pick(&jsonl(&o.out)[1], "arg0"), r#"["0x904","0x905"]"#);
    // find c: functions out of time are a cause of their own
    let gave_up = "were not searched: Hex-Rays gave up in the time each had, 60 s at most (`rda dec F --timeout SECONDS` gives one longer): ";
    has(&e.run("find c zzz").err, &[gave_up]);
    e.ok("py 'D = rda.decomp; D._budget = D.real_budget; D.forget(); 1'");
    // a pass over many functions gives each EACH at most (here 1 ms), with
    // no limit of its own too (a background build's): one function can't
    // hold it
    e.ok("py 'rda.decomp.EACH = 1; 1'");
    has(
        &e.run("--timeout 0 find c zzz").err,
        &[&gave_up.replace("60 s", "0 s")],
    );
    e.ok("py 'D = rda.decomp; D.EACH = 60000; D.forget(); 1'");
    let r = e.rows("--timeout 101 find calls trace --args -f 'function = relay'");
    assert_eq!(pick(&r[0], "arg0 arg1"), "a1 0x1");
    // a time in ms that IDA's `int` can't hold
    e.ok("py 'rda.decomp.forget(); 1'");
    has(&e.ok("--timeout 5000000 dec relay"), &["trace(a1, 1, "]);
}

#[test]
fn an_image_by_part_of_its_name_scopes_a_search() {
    // a cache's segments are `image:segment` (here, calls's .text named so):
    // -f 'image ~ X' reads only the images whose name has X, any case, as
    // `image = X` reads one; none: a note names the images there are
    let e = Env::new(&["calls"]);
    e.obj("open calls");
    e.ok(r#"py "import ida_segment; ida_segment.set_segm_name(ida_segment.get_segm_by_name('.text'), 'libRing:__TEXT.__text'); 1""#);
    let ring = e.rows("fn ls -f 'image = libRing'").len();
    assert!(ring > 2 && ring < e.rows("fn ls").len(), "{ring}");
    assert_eq!(e.rows("fn ls -f 'image ~ RING'").len(), ring);
    let r = e.rows("find c trace -f 'image ~ ring'");
    assert!(
        !r.is_empty() && r.iter().all(|r| r["image"] == "libRing"),
        "{r:?}"
    );
    // the C of libRing's functions alone was made
    let made = e.ok(r#"py 'T = rda.ctext._cache; len(T["lines"]) + len(T["failed"])'"#);
    assert_eq!(made.trim().parse::<usize>().unwrap(), ring);
    let o = e.run("find c trace -f 'image ~ zzz'");
    assert!(o.code == 0 && o.out.is_empty(), "{o:?}");
    has(
        &o.err,
        &["-f: no image here has 'zzz' in its name: libRing"],
    );
    has(
        &e.run("fn ls -f 'image = libX'").err,
        &["-f: no image here is 'libX': libRing"],
    );
    // a cache's database: find c searches the images it was opened for (the
    // CLI's `opened`), unless -f names one; nothing there: a note says how
    // to search them all. An image it has no segments of: all of them
    let find = |pattern: &str, opened: &str| {
        e.run(&[
            "py",
            &format!(
                r#"a = {{"pattern": "{pattern}", "opened": ["{opened}"], "limit": 0}}
r = rda.ctext.find_c(a)
while "continue" in r:
    r = rda.ctext.find_c({{**a, **r["continue"]}})
len(r["rows"])"#
            ),
        ])
    };
    let o = find("trace", "libRing");
    assert!(o.out.trim() != "0" && o.err.is_empty(), "{o:?}");
    has(
        &find("zzz", "libRing").err,
        &[
            "no line of the C of libRing's functions, the image this database was opened for: -f \"image ~ ''\" searches every image's",
        ],
    );
    let o = find("zzz", "libNone");
    assert!(o.err.is_empty(), "{o:?}");
}

#[test]
fn find_c_reads_the_likely_functions_first() {
    // out of its time it prints the matches it has, says how many functions
    // it read, and fails; the build goes on, and the whole answer follows
    let e = Env::new(&["masks.o", "hello"]);
    e.obj("open masks.o");
    let slow = r#"py 'T, C = rda.ctext, rda.ctx.Call
T.MANY = 3; T.whole = T.decomp.decompile, C.over
C.over = lambda self: True
T.decomp.decompile = lambda f, **k: (__import__("time").sleep(1), T.whole[0](f, **k))[1]'"#;
    let fast = "py 'T = rda.ctext; T.decomp.decompile, rda.ctx.Call.over = T.whole; T.MANY = 200'";
    // what goes on in the background would take turns with the next
    let end = |o: &Run| {
        let (_, pid) = o.err.split_once("in the background (pid ").unwrap();
        let pid = pid.split(|c: char| !c.is_ascii_digit()).next().unwrap();
        // SAFETY: the process this test's command just started.
        unsafe { libc::kill(pid.parse().unwrap(), libc::SIGTERM) };
    };
    e.ok(slow);
    let o = e.run(&["--timeout", "5", "find", "c", "+ 0x540) = "]);
    assert_eq!(o.code, 1, "{o:?}");
    assert_eq!(o.err.matches("read so far").count(), 1, "{o:?}");
    let rows = jsonl(&o.out);
    assert_eq!(col(&rows, "function"), ["far_down"], "{o:?}");
    has(
        &o.err,
        &[
            "these rows are from the ",
            " of 24 functions read so far, those that use 0x540 first",
            "`rda xref to '*($p + 0x540)'` lists every access at it",
            "error: find c ",
            "it goes on in the background",
        ],
    );
    end(&o);
    // none in those read: no "no results", which only the whole search says
    let o = e.run(&[
        "--timeout",
        "5",
        "-o",
        "compact",
        "find",
        "c",
        "no such text",
    ]);
    assert!(o.code == 1 && o.out.is_empty(), "{o:?}");
    has(&o.err, &["no match yet in the ", " functions read so far"]);
    end(&o);
    // once those likely to have it are read, waiting on is of no use: the
    // answer is theirs, and what finds the name without the C
    e.ok("py 'rda.ctext.FEW = 2'");
    let o = e.run(&["--timeout", "12", "find", "c", "&after"]);
    has(
        &o.err,
        &[
            "from the instructions, without the C: `rda xref to after` lists what uses it",
            "error: find c would take about ",
            " past its 12 s",
        ],
    );
    assert_eq!(o.err.matches("rda xref to after").count(), 1, "{o:?}");
    end(&o);
    e.ok("py 'rda.ctext.FEW = 20'");
    // a count of some of them would be a wrong answer
    // (with a filter rda applies itself, too)
    for count in ["", " -f 'line > 0'"] {
        let o = e.run(&*format!("--timeout 5 find c result --count{count}"));
        assert!(o.code == 1 && o.out.is_empty(), "{o:?}");
        assert!(!o.err.contains("read so far"), "{o:?}");
        end(&o);
    }
    // in a batch, under their own command's line
    let o = e.input(
        "batch - --keep-going",
        "info\n--timeout 5 find c '+ 0x540) = '\n",
    );
    let (_, after) = o.out.split_once("# --timeout 5 find c").unwrap();
    assert!(after.contains("far_down"), "{o:?}");
    assert!(!o.out.starts_with('{'), "{o:?}");
    e.ok(fast);
    assert_eq!(e.rows("find c '+ 0x540) = '"), rows);
    // the order alone changes: a sum, a wider access and a pointer's type
    // lead to the function too, and a name to those that refer to it
    let of = |pattern: &str, function: &str| {
        let o = e.ok(&*format!(
            "py 'T = rda.ctext; a = {{\"pattern\": \"{pattern}\", \"function\": \"{function}\"}}; s = set(T._scope(a)); r = T._likely(a, s)\nwhile r[0]: r = T._likely({{**a, \"ordering\": True}}, s)\nsorted(map(rda.names.qualified, r[1]))'"
        ));
        o.trim().to_string()
    };
    let first = |pattern: &str| of(pattern, "");
    assert_eq!(first("+ 0x540) = "), r#"["far_down"]"#);
    assert_eq!(first(r"\\+ 0x11540\\)"), r#"["far_up"]"#);
    assert_eq!(first("___chkstk_darwin("), r#"["by_probe"]"#);
    assert_eq!(first("v5 = v[0-9]"), "[]");
    // an import's callers, which call its stub
    e.obj("open hello");
    has(&e.ok(r#"-d hello py 'T = rda.ctext; a = {"pattern": "printf("}; s = set(T._scope(a)); [rda.names.qualified(f) for f in T._likely(a, s)[1]]'"#), &[r#""main""#]);
    // of the functions searched alone, and in no more than its time
    assert_eq!(of("+ 0x540) = ", "far_up"), "[]");
    assert_eq!(of("+ 0x540) = ", "far_d"), r#"["far_down"]"#);
    let late = r#"py 'T = rda.ctext; T.ORDER, was = -1, T.ORDER; T._first.clear()
a = {"pattern": "+ 0x540) = "}; r = T._likely(a, set(T._scope(a))); T.ORDER = was; r[0] is None'"#;
    assert_eq!(e.ok(late).trim(), "true");
}

#[test]
fn refs_from_below() {
    let e = Env::new(&["calls"]);
    e.obj("open calls");
    // data nothing refers to (inside the string "door"): the nearest
    // address below that something does, as code may step a register from it
    let o = e.run("xref to 0x402015");
    assert!(o.code == 0 && o.out.is_empty(), "{o:?}");
    has(
        &o.err,
        &[
            "nothing refers to 00402015, but 00402013, the start of the item holding it, is taken at ring+0x3a: a register stepped from there",
            "(`rda xref to 00402013`)",
        ],
    );
    has(
        &e.run("find const 0x402015").err,
        &["no instruction or data holds 0x402015; as an address, 00402013, the start of the item"],
    );
    // with references, or inside code, nothing about below
    let o = e.run("xref to 0x402013");
    assert!(!o.out.is_empty() && o.err.is_empty(), "{o:?}");
    assert!(!e.run("xref to ring+0x3b").err.contains("below"));
}

#[test]
fn member_refs() {
    let e = Env::new(&["fields"]);
    e.obj("open fields");
    e.ok("type create 'struct flags { unsigned ready : 1; unsigned mode : 3; unsigned level : 4; unsigned char tag; };
          union word { unsigned int all; struct { unsigned short lo, hi; } half; };
          struct box { int id; union word w; };'");
    for a in [
        "mode_of 'int (struct flags *f)'",
        "tag_of 'int (struct flags *f)'",
        "set_mode 'void (struct flags *f, int m)'",
        "hi_of 'int (struct box *b)'",
        "g_box box",
    ] {
        e.ok(&format!("type apply {a}"));
    }
    let access = |f: &str| {
        let r = e.rows(&["fn", "mem", f]);
        assert_eq!(r.len(), 1, "{f}: {r:?}");
        pick(&r[0], "kind size base offset field")
    };
    // a bitfield: its first byte (IDA 9.5's `m` is its bit offset)
    assert_eq!(access("mode_of"), "load 4 f 0x0 flags.mode");
    assert!(access("tag_of").ends_with(" flags.tag"));
    assert_eq!(access("set_mode"), "store 4 f 0x0 flags.mode");
    // through nested members, a union's among them: one access, of the last
    assert_eq!(access("hi_of"), "load 2 b 0x6 box.w.half.hi");
    assert_eq!(access("g_hi"), "load 2 g_box 0x6 box.w.half.hi");
    // xref to a member: accesses to its members too, each naming which
    let x = e.rows("xref to box.w --fields function,kind,field");
    assert_eq!(col(&x, "function kind field"), ["hi_of read box.w.half.hi"]);
    e.fails(
        "xref to flags.field_8",
        1,
        &[
            "flags has no member field_8 (its members: ready, mode, level, tag)",
            "`rda type field flags 0x8 NAME TYPE`",
        ],
    );
    let x = e.rows("xref to flags.mode --fields function,kind");
    assert_eq!(col(&x, "function kind"), ["mode_of read", "set_mode write"]);
    // `s[3].n`: of an array, or no `n` at all but a member of what is around `*s`
    e.ok("type create 'struct small { unsigned short n; };'");
    e.ok("type apply hi_of 'int (struct small *s)'");
    let r = e.rows("fn mem hi_of");
    assert_eq!(pick(&r[0], "base offset field element"), "s 0x6 small.n 3");
    let o = e.run("xref to small.n");
    assert!(o.out.contains(r#""element":3"#), "{o:?}");
    has(
        &o.err,
        &[
            "1 of these is not at the pointer but `element`s away",
            "the member isn't n",
        ],
    );
}

#[test]
fn mba_made_plain() {
    let e = Env::new(&["mba"]);
    e.obj("open mba");
    let ret = |cmd: &str| -> String {
        let c = e.ok(cmd);
        c.lines()
            .find(|l| l.contains("return "))
            .unwrap_or_else(|| panic!("no return in:\n{c}"))
            .trim()
            .to_string()
    };
    // Hex-Rays alone, then with gooMBA, then alone again: --mba's C isn't kept
    assert_eq!(ret("dec add"), "return (a2 ^ a1) + 2 * (a2 & a1);");
    assert_eq!(ret("dec add --mba"), "return a1 + a2;");
    assert_eq!(ret("dec add"), "return (a2 ^ a1) + 2 * (a2 & a1);");
    assert_eq!(ret("dec or_ --mba"), "return a1 | a2;");
    // 39 * (x | ~x) + 39 is 0 modulo 2^32
    assert_eq!(ret("dec poly --mba"), "return a1 + 7 + a2 + (a1 & a2);");
    e.fails("fn mem poly --mba --depth 1", 2, &["cannot be used with"]);
}

#[test]
fn code_in_segments_ida_classes_as_data() {
    // a protector's: __CODE has no section, __JUMP's doesn't say it holds
    // instructions, and IDA decodes only what the entry reaches there
    let e = Env::new(&["moved"]);
    let o = e.obj("open moved");
    assert_eq!(o["segments_classed"], 2, "{o}");
    let fns = e.rows("fn ls");
    assert_eq!(
        col(&fns, "name"),
        [
            "_plain",
            "_boot",
            "_run",
            "_say",
            "_late",         // exported, called by nothing
            "sub_100003069", // by its prologue
            "_execl",        // the moved stubs
            "_exit",
            "_puts", // in no table
        ]
    );
    // data among the code, exported too, stays data
    assert_eq!(e.rows("addr _key")[0]["kind"], "data");
    assert_eq!(e.rows("addr _motto")[0]["kind"], "string");
    // an import called through a table of the moved stubs' addresses
    assert_eq!(loc_fns(&e.rows("find calls _execl")), ["_run"]);
    assert_eq!(loc_fns(&e.rows("find calls _exit")), ["_late"]);
    // one called through its pointer, its name the stub's
    let r = e.rows("xref to _puts");
    assert_eq!(col(&r, "loc kind via"), ["_say+0xb call __imp__puts"]);
    // what the pass did is the baseline's, and once
    has(&e.ok("export"), &["nothing differs from the baseline"]);
    e.obj("open --recover");
    assert_eq!(e.rows("fn ls").len(), fns.len());
    // without the pass
    let plain = Env::new(&["moved"]);
    plain.obj("open moved --no-recover");
    assert_eq!(plain.rows("addr _late")[0]["kind"], "data");
}

#[test]
fn an_import_by_its_stub_or_its_symbol() {
    let e = Env::new(&["calls"]);
    e.obj("open calls");
    // `printf` is the import, `.printf` its PLT stub: the calls are the stub's
    let by_stub = e.rows("xref to .printf");
    assert!(!by_stub.is_empty());
    assert!(
        by_stub
            .iter()
            .all(|r| r["kind"] == "call" && r.get("via").is_none())
    );
    let by_name = e.rows("find calls printf");
    assert_eq!(col(&by_name, "from"), col(&by_stub, "from"));
    assert!(by_name.iter().all(|r| r["via"] == ".printf"), "{by_name:?}");
    assert_eq!(
        col(&e.rows("cg callers printf"), "name"),
        col(&e.rows("cg callers .printf"), "name")
    );
    // a function of the program's own that only jumps to an import is no
    // stub: what calls it doesn't call the import
    let e = Env::new(&["wraps"]);
    e.obj("open wraps");
    assert_eq!(col(&e.rows("cg callers shout"), "name"), ["twice"]);
    let mut callers = col(&e.rows("cg callers puts"), "name");
    callers.sort();
    assert_eq!(callers, ["main", "shout"]);
    let of = loc_fns(&e.rows("xref to puts"));
    assert_eq!(of, ["main", "main", "shout", "off_404000"]);
}
