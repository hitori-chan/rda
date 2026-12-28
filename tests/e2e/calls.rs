//! Prototypes and calls: a variable number of arguments, code a compiler
//! outlined, imports, what a call's arguments are.

use super::*;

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

/// Callers call an import by its stub, whose prototype IDA has from its
/// library: a person's for the import is the stub's too.
#[test]
fn a_persons_prototype_for_an_import_reaches_its_callers() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    let call = r#"printf("%s: %d\n""#;
    has(&e.ok("dec main"), &[call]);
    e.ok(&[
        "type",
        "apply",
        "printf",
        "int f(int fd, const char *format, ...)",
    ]);
    has(&e.ok("dec main"), &[r#"printf((int)"%s: %d\n""#]);
    has(
        &e.ok("dec .printf"),
        &["printf(int fd, const char *format, ...)"],
    );
    e.ok("undo");
    has(&e.ok("dec main"), &[call]);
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
