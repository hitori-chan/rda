//! Linux kernel modules: a kernel's tables, and the types of its BTF.

use super::*;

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
