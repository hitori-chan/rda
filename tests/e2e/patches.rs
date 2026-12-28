//! Patches: what IDA knows of the code around one, before and after, and
//! once it is taken back.

use super::*;

#[test]
fn a_patch_keeps_the_function_and_what_was_said_of_it() {
    let e = Env::new(&["hello2"]);
    e.obj("open hello2");
    e.ok("type apply compute 'int (int n, int m)'");
    e.ok("cmt set compute+0x1 'the frame'");
    let (before, code) = (e.obj("fn get compute"), e.ok("dis compute"));
    // the first instructions: the function starts there, a comment beside one
    e.ok("patch nop compute -n 2");
    let nops = e.ok("dis compute");
    assert_eq!(nops.matches("nop").count(), 4, "{nops}");
    assert_eq!(nops.matches("the frame").count(), 1, "{nops}");
    has(&e.ok("dec compute"), &["int compute(int n, int m)"]);
    let x = e.ok("export");
    has(&x, &["'the frame' --kind line", "type apply "]);
    assert!(!x.contains("fn rm"), "{x}");
    e.ok("patch rm compute");
    assert_eq!(e.obj("fn get compute"), before);
    assert_eq!(
        col(&e.rows("cmt ls"), "loc text"),
        ["compute+0x1 the frame"]
    );
    assert_eq!(e.ok("dis compute"), code);
    // a longer instruction runs into the ones after it, and goes again
    let main = e.ok("dis main");
    e.ok("patch bytes main+0x17 b8");
    has(&e.ok("dis main"), &["eax, 0x9ae8fc45"]);
    e.ok("patch rm main+0x17");
    assert_eq!(e.ok("dis main"), main);

    // a first instruction of another length: IDA keeps the one a function
    // starts with, and drops a function of a single one left
    e.ok("type apply _start 'void (long a, void *b)'");
    e.ok("cmt set _start 'the entry' --kind func");
    e.ok("sym rename _start+0x4 second");
    for f in ["_start", "_dl_relocate_static_pie", ".printf"] {
        let all = || {
            let c = e.run(&format!("dec {f}")).out;
            let about = e.ok(&format!("fn get {f}"));
            [
                c,
                about,
                e.ok(&format!("dis {f}")),
                e.ok("sym ls --limit 0"),
            ]
        };
        let before = all();
        e.ok(&format!("patch nop {f} -n 1"));
        assert!(e.ok(&format!("dis {f}")).matches("nop").count() >= 4, "{f}");
        has(
            &e.ok(&format!("dec {f}")),
            &[f.trim_start_matches(['.', '_'])],
        );
        e.ok(&format!("patch rm {f}"));
        assert_eq!(all(), before);
    }

    // a comment refused before anything is written is no step to undo
    let steps = e.rows("undo --list").len();
    e.fails("cmt set compute+0x4 x --kind dec", 1, &["no statement of"]);
    assert_eq!(e.rows("undo --list").len(), steps);
}

/// A patch over all of a function's code: the function right behind it
/// stays as it was, with what people said of it.
#[test]
fn a_patch_leaves_the_next_function_alone() {
    let e = Env::new(&["hello2"]);
    e.obj("open hello2");
    e.ok("type apply add 'int (int left, int right)'");
    e.ok("cmt set add 'about it' --kind func");
    let next = || [e.ok("fn get add"), e.ok("dec add"), e.ok("dis add")];
    // what it says of the time aside
    let export = || {
        let out = e.ok("export");
        let lines = out.lines().filter(|l| !l.starts_with('#'));
        lines.map(str::to_string).collect::<Vec<_>>()
    };
    let (before, said) = (next(), export());
    e.ok("patch bytes frame_dummy b8"); // five bytes, to add+0xffffffff
    assert_eq!(next(), before);
    e.ok("patch rm frame_dummy");
    assert_eq!(next(), before);
    assert_eq!(export(), said);
}

/// A patch that ends in a jump, in a stub of one: the byte left of the old
/// instruction doesn't take the code behind it for its own.
#[test]
fn a_patch_reads_no_code_past_its_jump() {
    let e = Env::new(&["shapes"]);
    e.obj("open shapes");
    let code = || e.ok("dis 0x2086 --end 0x2090");
    let (before, stub) = (code(), e.obj("fn get 0x2080"));
    has(&before, &["push", "jmp"]);
    e.ok("patch bytes 0x2080 e90b000000"); // leaves the byte at 0x2085
    assert_eq!(code(), before);
    e.ok("patch rm 0x2080");
    assert_eq!((code(), e.obj("fn get 0x2080")), (before, stub));
}

/// The first instruction of a function that others jump to: IDA calls it
/// far as its start moves, and Hex-Rays then finds its frame wrong.
#[test]
fn a_function_has_its_c_after_a_patch_at_its_start() {
    let e = Env::new(&["shapes"]);
    e.obj("open shapes");
    for f in ["0x2910", "0x2ad0"] {
        let c = e.ok(&format!("dec {f}"));
        e.ok(&format!("patch nop {f} -n 2"));
        e.ok(&format!("dec {f}"));
        e.ok(&format!("patch rm {f}"));
        assert_eq!(e.ok(&format!("dec {f}")), c);
    }
}

/// What Hex-Rays guessed of a function is no one's prototype: it goes with
/// the code it came from.
#[test]
fn a_guessed_prototype_goes_with_the_code_a_patch_replaced() {
    let e = Env::new(&["shapes"]);
    e.obj("open shapes");
    has(&e.ok("dec 0x2110"), &["(unsigned __int64 a1)"]);
    e.ok("patch bytes 0x2110 b801000000c3");
    let c = e.ok("dec 0x2110");
    assert!(c.contains("return 1;") && !c.contains("a1"), "{c}");
}

/// A jump into the middle of another function's first instruction leaves
/// that function as it is.
#[test]
fn a_function_a_patch_jumps_into_stays() {
    let e = Env::new(&["shapes"]);
    e.obj("open shapes");
    e.ok("cmt set 0x2070 mine");
    let all = || ["fn get", "dec", "dis"].map(|c| e.ok(&format!("{c} 0x2070")));
    all();
    let before = all();
    let r = e.run("patch bytes 0x2060 7510");
    assert!(!r.err.contains("no function now"), "{}", r.err);
    has(&e.ok("dis 0x2060"), &["jnz     short near ptr .strlen+2"]);
    assert_eq!(all(), before);
    e.ok("patch rm 0x2060");
    assert_eq!(all(), before);
}

#[test]
fn code_a_patch_took_away_comes_back() {
    let e = Env::new(&["hello2", "ends", "empty_base"]);
    e.obj("open hello2");
    let lost = |patch: &str, n: &str| {
        let note = format!("{n} of what was code there");
        has(&e.run(patch).err, &[&note]);
    };
    // bytes that are no instruction: a function's last one, then code in none
    let (dis, c) = (e.ok("dis compute"), e.ok("dec compute"));
    lost("patch bytes compute+0x39 06", "1 byte");
    e.ok("patch rm compute+0x39");
    assert_eq!((e.ok("dis compute"), e.ok("dec compute")), (dis, c));
    e.ok("fn rm add");
    let dis = e.ok("dis add -n 6");
    lost("patch bytes add '06 06 06 90 90'", "3 bytes");
    has(&e.ok("dis add -n 6"), &["nop"]);
    e.ok("patch rm add");
    assert_eq!(e.ok("dis add -n 6"), dis);

    // new code that runs on into what is behind its function
    let size = || e.obj("fn get 0x401030")["size"].clone();
    let before = size();
    e.ok("patch bytes 0x401030 b8");
    assert_ne!(size(), before);
    e.ok("patch rm 0x401030");
    assert_eq!(size(), before);

    // the stack's variables, where the patch took the room for them away
    for (file, f, patches) in [
        ("hello2", "compute", [2, 8]),
        ("ends", "logs", [1, 4]),
        ("empty_base", "start", [5, 8]),
    ] {
        if file != "hello2" {
            e.obj(&format!("open {file}"));
        }
        let rda = |c: &str| e.ok(&format!("-d {file} {c}"));
        let all = || (rda(&format!("dis {f}")), rda(&format!("dec {f}")));
        let before = all();
        has(&before.0, &["+var_"]);
        for n in patches {
            rda(&format!("patch nop {f} -n {n}"));
            e.run(&format!("-d {file} dec {f}"));
            rda(&format!("patch rm {f}"));
            assert_eq!(all(), before, "{f} {n}");
        }
        rda("close");
    }
}

/// What new code changes beside itself, `patch rm` brings back: a switch's
/// table in the code, which IDA reads as instructions with the jump gone;
/// the frame, from the pushes a function starts with; the registers saved
/// there, else variables in the C; a function that code in the middle of
/// another calls; the return address's size, of a function that returns far.
#[test]
fn what_a_patch_did_around_it_goes_with_it() {
    let files = [
        "inline_table.o",
        "walks_aarch64.o",
        "shapes",
        "hello2",
        "cases",
    ];
    let e = Env::new(&files);
    for f in files {
        e.obj(&format!("open {f}"));
    }
    let rda = |f: &str, c: &str| e.ok(&format!("-d {f} {c}"));
    for (file, f, patches) in [
        // the table's jump, `push {r4, lr}`
        (
            "inline_table.o",
            "by_kind",
            // at 1, too: a file loaded at 0
            &["0x1c 00000000", "0x1c 00bf00bf", "0 00000000", "1 414141"][..],
        ),
        // `stp x20, x19, …`
        ("walks_aarch64.o", "words", &["0x734 ffffffff"]),
        ("walks_aarch64.o", "after_the_last", &["0x780 00000000"]),
        // `call` into its own far part; `retf`
        ("shapes", "main", &["0x2390 e8c6feffff", "0x2852 cb"]),
        ("hello2", "add", &["0x401149 cb"]),
        // MIPS: the registers saved first
        (
            "cases",
            "0x2022c",
            &["0x20230 1e69fedaa0eee8b9997f5c7c2999fdaf"],
        ),
    ] {
        let all = || {
            let c = rda(file, &format!("dec {f}")); // first: it gives the stack's variables types
            (rda(file, &format!("dis {f}")), c)
        };
        let before = all();
        for p in patches {
            rda(file, &format!("patch bytes {p}"));
            rda(file, &format!("dec {f}"));
            let at = p.split(' ').next().unwrap();
            rda(file, &format!("patch rm {at}"));
            assert_eq!(all(), before, "{file} {p}");
        }
        assert_eq!(e.rows(&format!("-d {file} patch ls")).len(), 0);
    }
    assert_eq!(
        e.run("-d shapes fn ls sub_225B").out,
        "",
        "the patch's own function"
    );
    e.ok("-d hello2 cmt set 0x40113a inside");
    let r = e.run("-d hello2 patch bytes 0x401137 488b05");
    let note = "gone: the comment at 0040113a; `patch rm` brings it back";
    has(&r.err, &["inside an instruction now", note]);
}

/// What people say around a patch, before it is made or after, stays as it
/// goes: the database is as another with the same work and no patch.
#[test]
fn work_beside_a_patch_stays_as_it_goes() {
    const STATE: &str = "import idautils as u, ida_bytes as b, ida_funcs as F, ida_nalt as N, idc
for h in u.Heads():
    f, to = b.get_flags(h), [(hex(x.to), x.type) for x in u.XrefsFrom(h)]
    shown = f >> 32 & 0xffffffff, f >> 20 & 0xff if b.is_code(f) else 0, N.get_aflags(h) & 0xff0000
    print(hex(h), b.get_item_size(h), b.is_code(f), shown, b.get_cmt(h, 0), b.get_cmt(h, 1), idc.get_name(h), to)
for f in u.Functions():
    said = idc.get_type(f), F.get_func_cmt_ea(f, 0)
    print(hex(f), F.get_func_flags(f) & 3, said, [(hex(s), hex(e)) for s, e in u.Chunks(f)])";
    let stack = "py 'import ida_frame as R, ida_typeinf as T; \
                 print(R.define_stkvar_ea(0x40116a, \"mine\", -0x14, T.tinfo_t(\"int\")))'";
    let sign =
        "py 'import ida_bytes as b; print(b.toggle_sign(0x401172, 1), b.toggle_bnot(0x401172, 1))'";
    let field = "py 'import idc, ida_typeinf as T; \
                 T.idc_parse_types(\"struct pt {int x; int y;};\", 0); \
                 print(idc.op_stroff(0x40117a, 1, T.get_named_type_tid(\"pt\"), 0))'";
    // what the patch meets, said before it, the patch, said after it
    let hello2: &[(&str, &[&str], &str, &[&str])] = &[
        (
            "data in what it jumps over",
            &[],
            "0x401172 488b0502000000eb080606060606060606",
            &[],
        ),
        ("data far from it", &[], "0x401187 8b05832e0000", &[]),
        (
            "a comment beside it",
            &["cmt set 0x40118a beside"],
            "0x40118b 80",
            &[],
        ),
        (
            "a comment inside its code",
            &["cmt set 0x40113a inside"],
            "0x401137 488b05",
            &["dis add"],
        ),
        (
            "a comment on it",
            &["cmt set 0x401137 on"],
            "0x401137 ffffffffff",
            &[],
        ),
        (
            "a comment on its code",
            &[],
            "0x401142 9090",
            &["cmt set 0x401142 since"],
        ),
        ("a stack variable", &[stack], "0x40116a 90909090", &[]),
        ("a number's sign", &[sign], "0x40116a 90909090", &[]),
        (
            "a struct's field",
            &[field],
            "0x401172 ffffffffffffffffff",
            &["dis 0x40116a"],
        ),
        (
            "a function's start",
            &[
                "sym rename 0x40116a sum",
                "cmt set 0x40116a said --kind func",
            ],
            "0x40116a 06",
            &["dis 0x40116a"],
        ),
        (
            "a function's end since",
            &[],
            "0x401182 90",
            &["fn rm 0x40116a", "fn create 0x40116a --end 0x401194"],
        ),
        (
            "a prototype given since",
            &[],
            "0x401151 9090",
            &["type apply add 'void __noreturn add(int, int)'"],
        ),
        (
            "a prototype given before",
            &["type apply add 'int add(int a, int b)'"],
            "0x401151 ebfe",
            &[],
        ),
    ];
    let comments: &[&str] = &[
        "cmt set 0x1c jump",
        "cmt set 0x20 table",
        "cmt set 0x28 case",
    ];
    let table: &[(&str, &[&str], &str, &[&str])] = &[
        ("a switch", comments, "0 00000000", &[]),
        ("a switch's jump", &[], "0x1c 00000000", &[]),
        (
            "a switch's case",
            &["cmt set 0x2a two --kind repeatable"],
            "0x2a 00bf",
            &[],
        ),
    ];

    let shapes: &[(&str, &[&str], &str, &[&str])] = &[
        ("an instruction", &[], "0x31fb 9090909090", &[]),
        ("the frame's size", &[], "0x31a0 4881eca8000000", &[]),
        (
            "a variable named in the C",
            &["lvar rename 0x31a0 dest target"],
            "0x31a0 b801000000c3",
            &[],
        ),
    ];

    let mut wrong = vec![];
    for (file, functions, cases) in [
        ("hello2", &["0x401136", "0x40116a", "main"][..], hello2),
        ("inline_table.o", &["by_kind"], table),
        ("shapes", &["0x31a0"], shapes),
    ] {
        let e = Env::new(&[file]);
        std::fs::copy(e.work().join(file), e.work().join("alone")).unwrap();
        std::fs::write(e.work().join("state.py"), STATE).unwrap();
        let both = |commands: &[&str]| {
            for c in commands {
                e.ok(&format!("-d {file} {c}"));
                e.ok(&format!("-d alone {c}"));
            }
        };
        let state = |f: &str| {
            for _ in 0..2 {
                for c in functions {
                    e.run(&format!("-d {f} dec {c}")); // Hex-Rays' guesses, first
                }
            }
            let dec = |c: &&str| e.run(&format!("-d {f} dec {c}")).out;
            let dis = |c: &&str| e.run(&format!("-d {f} dis {c}")).out;
            let c: Vec<_> = functions.iter().map(dec).collect();
            let asm: Vec<_> = functions.iter().map(dis).collect();
            (c, asm, e.ok(&format!("-d {f} py -F state.py")))
        };
        for f in [file, "alone"] {
            e.obj(&format!("open {f}"));
        }
        for (what, before, patch, after) in cases {
            both(before);
            state(file);
            state("alone");
            let at = patch.split(' ').next().unwrap();
            e.ok(&format!("-d {file} patch bytes {patch}"));
            e.run(&format!("-d {file} dec {}", functions[0]));
            e.run(&format!("-d {file} dec {at}"));
            both(after);
            e.ok(&format!("-d {file} patch rm {at}"));
            if state(file) != state("alone") {
                wrong.push(what);
            }
        }
    }
    assert!(wrong.is_empty(), "not as without the patch: {wrong:#?}");
}

/// A call that a patch makes has a function start there. It goes with the
/// patch, but not with what someone said in its C.
#[test]
fn a_function_a_patch_made_stays_with_work_in_its_c() {
    let e = Env::new(&["shapes"]);
    e.obj("open shapes");
    let made = |work: Option<&str>| {
        e.ok("patch bytes 0x2390 e8c6feffff");
        e.ok("dec main");
        e.ok("dec sub_225B");
        if let Some(work) = work {
            e.ok(work);
        }
        e.ok("patch rm 0x2390");
        e.run("fn ls sub_225B").out
    };
    assert_eq!(made(None), "");
    has(&made(Some("lvar rename sub_225B v3 person")), &["sub_225B"]);
    has(&e.ok("dec sub_225B"), &["person"]);
}

/// 0.56 took no notes of what a patch changed: the function gets its
/// variables from IDA then.
#[test]
fn a_patch_without_notes_leaves_no_bare_offsets() {
    let e = Env::new(&["hello2"]);
    e.obj("open hello2");
    let all = || ["dec", "dis"].map(|c| e.ok(&format!("{c} add")));
    let before = all();
    e.ok("patch bytes 0x401136 b801000000c3");
    e.ok("dec add");
    e.ok(&[
        "py",
        "import json, ida_netnode; n = ida_netnode.netnode('$ rda patches')
runs = json.loads(n.getblob(0, 'J'))
for run in runs.values(): del run['noted']
n.delblob(0, 'J'); n.setblob(json.dumps(runs).encode(), 0, 'J')
for tag in 'INKLMQ': n.altdel_all(tag); n.supdel_all(tag)",
    ]);
    e.ok("patch rm 0x401136");
    assert_eq!(all(), before);
}

/// Several patches, some over others, looked at in C and taken back in
/// another order: each item, each reference, each function and comment is as
/// it was before the first.
#[test]
fn patches_taken_back_in_any_order_leave_nothing() {
    let files = ["walks_aarch64.o", "shapes", "hello2"];
    let e = Env::new(&files);
    let items = "import idautils as u, ida_bytes as b; \
        [(h, b.get_item_size(h), b.get_flags(h) & 0x600, [(x.to, x.type) for x in u.XrefsFrom(h)]) for h in u.Heads()]";
    for f in files {
        e.obj(&format!("open {f}"));
    }
    for (file, f, patches, order) in [
        // over each other; the first's note is what counts
        (
            "walks_aarch64.o",
            "0xa8c",
            &[
                "0xa94 ffffffffffffffff",
                "0xa96 ffffffff",
                "0xa98 ffffffffffffffff",
            ][..],
            &["0xa94", "0xa98", "0xa96"][..],
        ),
        // into the padding behind the function
        (
            "shapes",
            "0x2aa0",
            &["0x2aa4 ffffffff", "0x2aa6 ffffffffffffffff"],
            &["0x2aa6", "0x2aa4"],
        ),
        ("shapes", "0x2ab0", &["0x2ab1 e900000000"], &["0x2ab1"]),
        // a loop: Hex-Rays has its callers not return either
        (
            "hello2",
            "main",
            &["0x401146 ebfe", "0x40114a 90"],
            &["0x40114a", "0x401146"],
        ),
    ] {
        let all = || {
            let decs = ["dec", "dis"].map(|c| e.ok(&format!("-d {file} {c} {f}")));
            let ls = ["fn ls", "cmt ls"].map(|c| e.ok(&format!("-d {file} {c}")));
            (decs, ls, e.ok(&["-d", file, "py", items]))
        };
        all(); // Hex-Rays' guesses
        let before = all();
        for p in patches {
            e.ok(&format!("-d {file} patch bytes {p}"));
            e.run(&format!("-d {file} dec {f}"));
        }
        for at in order {
            e.run(&format!("-d {file} patch rm {at}")); // patches side by side are one
        }
        assert_eq!(e.rows(&format!("-d {file} patch ls")).len(), 0, "{file}");
        let now = all();
        assert_eq!(now.0, before.0, "{file} {patches:?}");
        assert_eq!(now.1, before.1, "{file} {patches:?}");
        assert!(
            now.2 == before.2,
            "{file} {patches:?}: items or references differ"
        );
    }
}

/// A call that never returns, patched in, ends all that calls the function:
/// the C of these is whole again after the patch, whoever gave them their
/// prototypes, and whatever was made anew meanwhile.
#[test]
fn callers_go_on_again_once_a_patch_is_gone() {
    let e = Env::new(&["patched"]);
    let decs = || ["main", "twice", "check"].map(|f| e.ok(&format!("dec {f}")));
    let noret = || e.ok("fn ls -f noret=true --fields address");
    let fresh = || {
        e.run("close --no-save"); // none open the first time
        e.obj("open patched --fresh");
        noret()
    };
    let begin = fresh();
    let whole = |why: &str| {
        let [main, twice, check] = decs();
        has(&main, &["printf(", "total(", "sel("]);
        has(&twice, &["leaf(", "return"]);
        has(&check, &["sel(", "return"]);
        for c in [&main, &twice, &check] {
            assert!(
                !c.contains("noreturn") && !c.contains("JUMPOUT"),
                "{why}: {c}"
            );
        }
        assert_eq!(noret(), begin, "{why}");
    };
    whole("before");
    for typed in ["", "twice", "check"] {
        fresh();
        if !typed.is_empty() {
            e.ok(&["type", "apply", typed, "int f(int n)"]);
        }
        e.ok("patch bytes 0x40132c e8cfffffff"); // `call sel` made `call die`
        e.ok("dec main twice check");
        assert_ne!(noret(), begin, "{typed:?} typed");
        e.ok("patch rm 0x40132c");
        whole(&format!("{typed:?} typed"));
    }
    fresh();
    // the function taken away and made again over the patch, an endless loop
    let spin = "patch bytes check ebfe";
    let anew = || {
        e.ok("fn rm check");
        e.ok("fn create 0x401320 --end 0x40133f");
    };
    e.ok(spin);
    anew();
    assert_ne!(noret(), begin);
    e.ok("patch rm check");
    whole("made again");
    // one that only jumps to `main` has its prototype from IDA, not from a person
    e.ok("patch bytes check e96bfdffff");
    anew();
    assert!(!e.ok("export").contains("type apply"));
    e.ok("patch rm check");
    has(&e.ok("dec check"), &["check(__int64 a1)"]);
    whole("a jump");
    // but a person's `__noreturn` stays
    e.ok(spin);
    e.ok("type apply check 'void __noreturn f(void)'");
    e.ok("patch rm check");
    has(&noret(), &["00401320"]);
    // and what IDA said of those that call it, whatever the patch in one was
    let typed = |patched: &[&str]| {
        fresh();
        for at in patched {
            e.ok(&["patch", "nop", at]);
        }
        e.ok("type apply check 'void __noreturn f(int n)'");
        e.ok("dec main twice");
        if let Some(at) = patched.first() {
            e.ok(&["patch", "rm", at]);
        }
        let c = e.ok("dec main twice");
        (noret(), c, e.ok("dis twice"))
    };
    let without = typed(&[]);
    has(&without.0, &["00401350"]);
    assert_eq!(typed(&["0x401350"]), without);
    // its last two instructions: IDA cuts it off at the call
    assert_eq!(typed(&["0x40137c", "0x40137d"]), without);
}

/// `__noreturn` said of a function while a patch is in one that calls it, or
/// in one that calls that: once the patch is gone, what returns and what is
/// code is as without it, and no function ends before its code does. In each
/// copy another instruction is patched, in every other one a second too.
#[test]
fn not_to_return_said_beside_a_patch() {
    const STATE: &str = "import idautils as u, ida_bytes as b, ida_funcs as F, idc
for f in u.Functions():
    name = idc.get_func_name(f)
    if not name.startswith('sub_'):  # of code that nothing gets to
        print(name, F.get_func_flags(f) & 1)
for h in u.Heads():
    if b.is_code(b.get_flags(h)):
        print(hex(h), b.get_item_size(h))";
    const COPIES: usize = 20;
    let files = ["aarch64", "armv7a", "i386", "x86_64"].map(|t| format!("noret_{t}.o"));
    let e = Env::new(&files.each_ref().map(String::as_str));
    std::fs::write(e.work().join("state.py"), STATE).unwrap();
    let functions = |k: usize| format!(" twice{k} tail{k} some{k} user{k}");
    for file in &files {
        std::fs::copy(e.work().join(file), e.work().join("alone.o")).unwrap();
        e.obj(&format!("open {file}"));
        e.obj("open alone.o --fresh");
        let place = |k: usize, step: usize| {
            let f = ["twice", "tail", "some", "user"][(k + step) % 4];
            let code = e.rows(&format!("-d {file} dis {f}{k} -o jsonl"));
            code[(k / 4 * 2 + step) % code.len()]["address"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let (mut patched, mut alone) = (String::new(), String::new());
        for k in 0..COPIES {
            let at: Vec<_> = (0..=k % 2).map(|step| place(k, step)).collect();
            let said = format!("type apply stop{k} 'void __noreturn f(int n)'\n");
            let looked = format!("dec{}\n", functions(k)).repeat(k / 2 % 2);
            for a in &at {
                patched += &format!("patch nop {a}\n");
            }
            patched += &format!("{looked}{said}{looked}");
            for a in &at {
                patched += &format!("patch rm {a}\n");
            }
            alone += &format!("{looked}{said}{looked}");
        }
        let every: String = (0..COPIES).map(functions).collect();
        let state = |of: &str, lines: &str| {
            let r = e.input(&format!("-d {of} batch"), lines);
            assert_eq!(r.code, 0, "{of}: {}", r.err);
            let c = e.ok(&format!("-d {of} dec {every}"));
            assert!(!c.contains("JUMPOUT"), "{of}: {c}");
            e.ok(&format!("-d {of} py -F state.py"))
        };
        let (with, without) = (state(file, &patched), state("alone.o", &alone));
        let with: std::collections::HashSet<_> = with.lines().collect();
        let wrong: Vec<_> = without.lines().filter(|l| !with.contains(l)).collect();
        assert!(wrong.is_empty(), "{file}: {wrong:#?}");
        e.ok("-d alone.o close --no-save");
    }
}

/// As above, step by step: with a jump table, whose targets IDA makes code
/// by itself, and with the patches removed in the order they came.
#[test]
fn what_a_patch_and_a_prototype_cut_off_comes_back() {
    let e = Env::new(&["noret_switch.o"]);
    e.obj("open noret_switch.o");
    let run = |lines: &str| {
        let r = e.input("batch", lines);
        assert_eq!(r.code, 0, "{}", r.err);
    };

    // the instruction after the patched one, while another patch is in
    let was = e.rows("dis pick0 -o jsonl");
    run("patch bytes pick0+0x30 90
patch bytes twice0+0x1c 90
type apply stop0 'void __noreturn f(int n)'
patch rm pick0+0x30
patch rm twice0+0x1c
");
    let code = |rows: &[Json]| -> Vec<String> {
        rows.iter()
            .map(|r| format!("{} {}", r["address"], r["bytes"]))
            .collect()
    };
    assert_eq!(code(&e.rows("dis pick0 -o jsonl")), code(&was));

    // what Hex-Rays guessed while another patch was in
    let was = e.ok("dec pick1");
    has(&was, &["__int64 __fastcall pick1(int a1)"]);
    run("patch nop pick1+0x5e
patch bytes tail1+0xc cc
patch rm pick1+0x5e
dec tail1 pick1
patch rm tail1+0xc
");
    assert_eq!(e.ok("dec pick1"), was);

    // a prototype that doesn't say `__noreturn` doesn't take it back
    let plain = "type apply stop2 'void f(int n)'";
    e.ok("type apply stop2 'void __noreturn f(int n)'");
    let o = e.run(plain);
    has(&o.err, &["IDA had stop2 as one that doesn't return"]);
    has(&e.ok("fn ls twice2"), &["\"noret\":true"]);
    e.ok("undo -n 2");
    let o = e.run(plain);
    assert!(!o.err.contains("doesn't return"), "{o:?}");
}

#[test]
fn a_far_return_is_gone_with_its_patch() {
    // `retf`: IDA calls the function far, and the one that jumps there
    let e = Env::new(&["hello", "far.o", "noret_switch.o"]);
    e.obj("open hello");
    let c = e.ok("dec frame_dummy");
    e.ok("patch bytes register_tm_clones cb");
    e.fails("dec frame_dummy", 1, &["function frame is wrong"]);
    e.ok("patch rm register_tm_clones");
    assert_eq!(e.ok("dec frame_dummy"), c);

    // one that is far by itself stays so
    e.obj("open far.o");
    let far = || {
        e.ok("-d far.o py '[bool(ida_funcs.get_func_flags(idc.get_name_ea_simple(n)) & ida_funcs.FUNC_FAR) for n in (\"near1\", \"hfar\", \"both\")]'")
    };
    let was = far();
    assert_eq!(was.trim(), "[false,true,true]");
    e.ok("-d far.o patch bytes near1 cb");
    e.ok("-d far.o patch rm near1");
    assert_eq!(far(), was);

    // one that several call, and one jumps to
    e.obj("open noret_switch.o");
    let far = "-d noret_switch.o py '[idc.get_func_name(f) for f in idautils.Functions() if ida_funcs.get_func_flags(f) & ida_funcs.FUNC_FAR]'";
    e.ok("-d noret_switch.o patch bytes stop2 cb");
    assert_eq!(e.ok(far).trim(), r#"["stop2","jump2"]"#);
    e.ok("-d noret_switch.o patch rm stop2");
    assert_eq!(e.ok(far).trim(), "[]");
}

/// Taken back in parts, or with something removed meanwhile: comments of
/// IDA's, and data that the code points into.
#[test]
fn what_ida_said_near_a_patch_is_as_it_was() {
    let e = Env::new(&["patched", "offsets_x86_64.o"]);
    e.obj("open patched");
    e.obj("open offsets_x86_64.o");
    let e_dis = |f: &str, at: &str| e.ok(&format!("-d {f} dis {at}"));
    // `leaf` adds a number that is an address inside this padding
    let padding = || e_dis("patched", "0x4011b2 -n 1");
    has(&padding(), &["align   8"]);
    e.ok("-d patched patch bytes leaf c3");
    e.ok("-d patched patch rm leaf");
    has(&padding(), &["align   8"]);

    has(&e_dis("patched", "sel -n 1"), &["; switch 8 cases"]);
    e.ok("-d patched patch bytes sel+0xf 91"); // in its jump by the table
    e.ok("-d patched cmt rm sel");
    e.ok("-d patched patch rm sel+0xf");
    assert!(!e_dis("patched", "sel -n 1").contains(';'));

    let call = e_dis("offsets_x86_64.o", "0x54 -n 1");
    has(&call, &["; PIC mode"]);
    e.ok("-d offsets_x86_64.o patch bytes 0x54 1122334455");
    e.ok("-d offsets_x86_64.o patch rm 0x54 2");
    e.ok("-d offsets_x86_64.o patch rm 0x56");
    assert_eq!(e_dis("offsets_x86_64.o", "0x54 -n 1"), call);
}

/// Two segments that meet in memory, with another's bytes between them in
/// the file: one patch over both is written to two places.
#[test]
fn a_patch_over_two_segments_is_exported_to_both() {
    let e = Env::new(&["apart"]);
    e.obj("open apart");
    e.ok("patch bytes 0x1000c 9090909041424344");
    has(&e.ok("patch export out"), &["(1 patch, 8 bytes"]);
    let mut want = std::fs::read(e.work().join("apart")).unwrap();
    want[0xf4..0xf8].copy_from_slice(&[0x90; 4]);
    want[0x108..0x10c].copy_from_slice(b"ABCD");
    assert!(std::fs::read(e.work().join("out")).unwrap() == want);
}

/// A variable is found where it lives, whatever type it has since: Hex-Rays
/// calls it something else, or the register by another name.
#[test]
fn a_variable_of_another_type_is_the_same_one() {
    let e = Env::new(&["patched", "walks_aarch64.o"]);
    e.obj("open walks_aarch64.o");
    let v = e.obj("lvar retype words i int");
    assert_eq!(v["type"], "int", "{v}");

    e.obj("open patched");
    e.ok("use patched");
    e.ok("lvar rename total v5 cursor");
    e.ok("lvar cmt total cursor 'walks it'");
    e.ok("lvar retype total cursor 'unsigned int'");
    let c = e.ok("dec total");
    e.ok("export --out work");
    e.ok("undo -n 3");
    assert!(!e.ok("dec total").contains("cursor"));
    e.ok("batch work");
    assert_eq!(e.ok("dec total"), c);
}

/// IDA names and types some by itself: `main`, by the code that calls it; a
/// C++ method's parameters, by its name. Neither goes with the bytes.
#[test]
fn a_patched_function_keeps_what_ida_knows_of_it() {
    let e = Env::new(&["shapes", "inherit.o"]);
    e.obj("open shapes");
    e.obj("open inherit.o");
    e.ok("-d shapes dec main");
    e.ok("-d shapes patch bytes main 4157"); // the bytes that are there
    has(
        &e.ok("-d shapes dec main"),
        &["main(int argc, const char **argv"],
    );
    e.ok("-d shapes undo");

    let c = || e.ok("-d inherit.o dec 0x50");
    let before = c();
    has(&before, &["Fend *__fastcall Fend::release(Fend *this)"]);
    e.ok("-d inherit.o patch bytes 0x54 1f2003d5"); // a NOP
    has(&c(), &["Fend::release(Fend *this)"]);
    e.ok("-d inherit.o patch rm 0x54");
    assert_eq!(c(), before);
}

/// Hex-Rays reads a pointer in a patched function, and IDA shows the number
/// that its caller gives it as an address: not after the patch.
#[test]
fn a_number_is_no_address_once_the_patch_is_gone() {
    let e = Env::new(&["numbers.so"]);
    e.obj("open numbers.so");
    let state = || {
        for f in ["five", "plus", "with_a_number"] {
            e.ok(&format!("dec {f}"));
        }
        (e.ok("dec with_a_number"), e.ok("dis with_a_number"))
    };
    state();
    let before = state();
    has(&before.1, &["mov     edi, 0x24"]);
    e.ok("patch bytes plus+3 8b3f90"); // `mov edi, [rdi]`
    has(&state().1, &["mov     edi, (offset "]);
    e.ok("patch rm plus+3");
    assert_eq!(state(), before);
}

/// How an operand is shown is people's to say, and comes back.
#[test]
fn operands_are_shown_as_before_a_patch() {
    let e = Env::new(&["hello2"]);
    e.obj("open hello2");
    e.ok(&["type", "create", "enum Step { STEP_ONE = 1 };"]);
    // `mov esi, 3` in binary, `add eax, 1` by its name
    let show = "import ida_bytes as b, ida_typeinf as t; b.op_bin(0x40118d, 1); \
                b.op_enum(0x401199, 1, t.get_named_type_tid('Step'), 0)";
    e.ok(&["py", show]);
    let before = e.ok("dis compute");
    has(&before, &["mov     esi, 11b", "add     eax, STEP_ONE"]);
    for hex in ["0f1f440000", "b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8"] {
        e.ok(&["patch", "bytes", "0x40118d", hex]);
        e.ok("patch rm 0x40118d");
        assert_eq!(e.ok("dis compute"), before, "{hex}");
    }
}

/// The start of a function moves aside as its first instruction gets
/// another length, or is made two by a jump into it, and Hex-Rays has what
/// was said in the C by that start.
#[test]
fn a_function_keeps_all_that_was_said_through_a_patch_at_its_start() {
    let e = Env::new(&["hello2", "theirs_aarch64.o"]);
    // the patched function itself; and one that another's patch jumps into,
    // or is written over
    let word = "fourth_word";
    for (file, f, var, line, at, patches) in [
        (
            "hello2",
            "compute",
            "a1",
            "compute+0x1d",
            "compute",
            vec!["b801000000"],
        ),
        (
            "theirs_aarch64.o",
            word,
            "list",
            "fourth_word+0xc",
            "0x2c",
            vec!["02000014", "000080d2c0035fd6"],
        ),
    ] {
        e.obj(&["open", file]);
        let rda = |c: &str| e.ok(&format!("-d {file} {c}"));
        if var == "list" {
            rda(&format!("type apply {f} 'long {f}(int *list)'"));
        }
        rda(&format!("lvar cmt {f} {var} 'an argument'"));
        rda(&format!("cmt set {f} 'a function' --kind func"));
        rda(&format!("cmt set {line} 'a line of the C' --kind dec"));
        rda(&format!("tag add {f} decoded"));
        let all = || {
            [
                format!("dec {f}"),
                format!("dis {f}"),
                format!("fn get {f}"),
                "export".into(),
            ]
            .map(|c| rda(&c))
        };
        let before = all();
        has(
            &before[0],
            &["an argument", "a function", "a line of the C"],
        );
        for patch in patches {
            rda(&format!("patch bytes {at} {patch}"));
            has(
                &rda("export"),
                &[
                    "'an argument'",
                    "'a function'",
                    "'a line of the C'",
                    "decoded",
                ],
            );
            rda(&format!("fn get {f}"));
            rda(&format!("patch rm {at}"));
            let after = all();
            for i in 0..3 {
                assert_eq!(after[i], before[i], "{f}");
            }
            let work = |x: &str| {
                x.lines()
                    .filter(|l| !l.starts_with('#'))
                    .map(String::from)
                    .collect::<Vec<_>>()
            };
            assert_eq!(work(&after[3]), work(&before[3]), "{f}");
        }
        rda("close");
    }
}

#[test]
fn long_patches_and_what_a_comment_replaces() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // a patch longer than one of IDA's records holds
    let bytes = "41".repeat(300);
    let seg = e.rows("mem map -f 'name = \".eh_frame\"'")[0]["start"]
        .as_str()
        .unwrap()
        .to_string();
    e.ok(&["patch", "bytes", &seg, &bytes]);
    let p = e.rows("patch ls");
    assert_eq!((p.len(), &p[0]["size"]), (1, &json!(300)), "{p:?}");
    has(&e.ok("export"), &[&format!("patch bytes {seg} {bytes}")]);
    // a part put back: what is left on each side of it
    e.ok(&["patch", "rm", &format!("{seg}+0x64"), "8"]);
    assert_eq!(col(&e.rows("patch ls"), "size"), ["100", "192"]);
    e.ok("undo");
    assert_eq!(e.rows("patch ls").len(), 1);
    e.ok(&["patch", "rm", &seg]);
    assert!(e.rows("patch ls").is_empty());

    // a function's repeatable comment (the GUI's `;`) goes too
    e.ok("py \"import ida_funcs; ida_funcs.set_func_cmt_ea(rda.target.resolve('add'), 'adds two', True)\"");
    assert_eq!(
        col(&e.rows("cmt ls"), "loc kind text"),
        ["add func adds two"]
    );
    e.ok("cmt rm add");
    assert!(e.rows("cmt ls").is_empty());

    // a prototype with IDA's list of the registers a function changes
    e.ok("type apply add 'int __usercall __spoils<rcx,rdx> f@<eax>(int a@<edi>, int b@<esi>)'");
    has(&e.ok("fn get add"), &["__spoils<"]);
    // a mangled name says which overload; one two print as is taken
    e.ok("sym rename add _Z3sumii");
    e.ok("sym rename mul _Z3sumi");
    e.fails("sym rename compute sum", 1, &["sum already names"]);
}
