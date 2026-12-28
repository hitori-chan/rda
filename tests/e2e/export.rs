//! What counts as a person's work, and writing it down as commands that
//! bring it back.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;

use super::*;

#[test]
fn reading_is_no_work() {
    // what Hex-Rays makes as rda decompiles (x86's vector types, a call's
    // argument comments, prototypes it guesses) is IDA's: an export lists
    // what people changed, in the process that read and past a save
    let e = Env::new(&["shapes"]);
    let none = "nothing differs from the baseline";
    e.obj("open shapes");
    e.ok("find c zzqqzz");
    let types = e.rows("type ls -f 'name ~ __m128'").len();
    assert!(types > 0, "Hex-Rays made its vector types");
    has(&e.ok("export"), &[none]);
    // one a pass changed after IDA did, and IDA again after it; one a person
    // changed in between
    e.ok(r#"py "
import ida_bytes
A, H = rda.annot, rda.hooks
a, b = list(rda.ida.functions())[:2]
def idas(ea, text):
    with H.hexrays():
        ida_bytes.set_cmt(ea, text, False)
idas(a, '#1'); idas(b, '#1')
A.before_passes(); ida_bytes.set_cmt(a, '#2', False); A.settle()
idas(a, '#3')
ida_bytes.set_cmt(b, 'mine', False); idas(b, '#3')
1""#);
    let x = e.ok("export");
    has(&x, &[": 1 comment\n", " '#3' --kind line\n"]);
    e.ok(r#"py "import ida_bytes; [ida_bytes.set_cmt(f, '', False) for f in list(rda.ida.functions())[:2]]; 1""#);
    has(&e.ok("export"), &[none]);
    // a type's change by a person is theirs, on one Hex-Rays made too
    e.ok("cmt set main 'the entry'");
    e.ok("-d shapes close");
    has(&e.ok("export"), &[": 1 comment\n"]);
    // a database from before the record: known by what they are
    e.ok(r#"py "import ida_netnode; ida_netnode.netnode(\"$ rda ida's\", 0, False).kill(); 1""#);
    has(&e.ok("export"), &[": 1 comment\n"]);
}

#[test]
fn what_no_event_tells_is_work() {
    // what a script queues runs as the next command starts: the script's
    let e = Env::new(&["wrapped", "shapes"]);
    for open in ["open wrapped", "open wrapped --fresh --no-recover"] {
        e.obj(open);
        e.run("fn rm 0x40004008");
        e.ok("py 'rda.annot.save(rda.annot.snapshot()); 1'"); // as if IDA had missed it
        has(&e.ok("export"), &["nothing differs from the baseline"]);
        e.ok("py 'import ida_auto; ida_auto.auto_make_proc(0x40004008); 1'");
        has(&e.ok("export"), &[": 1 function\n", "fn create 40004008 "]);
        e.ok("close --no-save");
    }
    // a person's prototype that says what Hex-Rays guessed, on one it typed
    e.obj("open shapes");
    e.ok("-d shapes find c zzqqzz");
    let typed = e.ok(r#"-d shapes py "
import ida_nalt, ida_typeinf
t, O = ida_typeinf.tinfo_t(), rda.origin
[f'{f:x} {t}' for f in rda.ida.functions() if ida_nalt.get_tinfo(t, f) and O._get(rda.ida.node(O._NODE), 't', f)][0]""#);
    let (at, proto) = typed.trim().split_once(' ').unwrap();
    has(
        &e.ok("-d shapes export"),
        &["nothing differs from the baseline"],
    );
    e.ok(&["-d", "shapes", "type", "apply", at, proto]);
    has(&e.ok("-d shapes export"), &[": 1 prototype\n"]);
    e.ok("-d shapes undo");
    // a declaration alone: IDA makes them too
    e.ok("-d shapes type create 'struct Later;'");
    has(&e.ok("-d shapes export"), &[": 1 type\n"]);
    e.ok("-d shapes undo");
    // a variable's setting where the C has no such variable now: no line can
    // tell it; said, and it holds the database back
    e.ok(r#"-d shapes py "
import ida_hexrays as h
f = [f for f in rda.ida.functions() if rda.names.qualified(f) == 'main'][0]
v = [v for v in h.decompile(f).get_lvars() if v.name][0]
i = h.lvar_saved_info_t()
i.ll, i.name = v, 'count'
i.ll.defea = f + 1
h.modify_user_lvar_info(f, h.MLI_NAME, i)""#);
    let o = e.run("-d shapes export");
    has(&o.err, &["1 setting of local variables left out"]);
    e.ok("-d shapes close");
    std::fs::remove_file(e.work().join("shapes")).unwrap();
    let o = e.run("prune --gone --yes");
    has(&o.err, &["it holds work (1 variable)"]);
}

#[test]
fn a_scripts_work_is_told_from_idas() {
    // what a script queues for IDA's analysis is the script's, decompiled
    // for or not, before or after; what Hex-Rays changes for it is IDA's
    let e = Env::new(&["wrapped", "shapes"]);
    e.obj("open wrapped");
    e.run("fn rm 0x40004008");
    e.ok("py 'rda.annot.save(rda.annot.snapshot()); 1'"); // as if IDA had missed it
    e.ok("save");
    let queue = "ida_auto.auto_make_proc(0x40004008)";
    let mine = "rda.decomp.decompile(f)";
    let raw = "ida_hexrays.decompile(f)";
    for steps in [
        [queue, mine, "1"],
        [queue, raw, "1"],
        [mine, queue, "1"],
        [raw, queue, "1"],
        [raw, queue, mine],
    ] {
        let py = format!(
            "import ida_auto, ida_hexrays\nf = [*rda.ida.functions()][-1]\n{}\n1",
            steps.join("\n")
        );
        std::fs::write(e.work().join("s.py"), &py).unwrap();
        // Hex-Rays makes no function there as it decompiles this one
        let made = format!(
            "{}\nrda.ida.func_start(0x40004008) is None",
            py.replace(queue, "1")
        );
        assert_eq!(e.ok(&["py", &made]).trim(), "true");
        e.ok("py -F s.py");
        let x = e.ok("export");
        assert!(x.contains("fn create 40004008 "), "{py}: {x}");
        e.ok("close --no-save");
    }
    e.obj("open shapes");
    e.ok(r#"-d shapes py "
import ida_hexrays
for f in rda.ida.functions():
    try: ida_hexrays.decompile(f)
    except ida_hexrays.DecompilationFailure: pass
1""#);
    has(
        &e.ok("-d shapes export"),
        &["nothing differs from the baseline"],
    );
    // a type it gives is its own; the comments IDA's analysis then puts on
    // the calls' arguments aren't, run by the script or after it
    for wait in ["1", "idc.auto_wait()"] {
        let py = format!(
            r#"
import ida_auto, ida_typeinf, idc
f = [f for f in rda.ida.functions() if rda.names.qualified(f) == 'main'][0]
t = ida_typeinf.tinfo_t()
to = {{x.to for s, e in rda.ida.chunks(f) for h in rda.ida.heads(s, e) for x in rda.ida.refs_from(h)}}
for g in sorted(g for g in to if g != f and rda.ida.func_start(g) == g):
    ida_typeinf.parse_decl(t, None, 'int f(int zed_one, int zed_two);', 1)
    ida_typeinf.apply_tinfo(g, t, ida_typeinf.TINFO_DEFINITE)
{wait}
1"#
        );
        e.ok(&["-d", "shapes", "py", &py]);
        assert!(e.ok("-d shapes cmt ls --all").contains("zed_"), "{wait}");
        let x = e.ok("-d shapes export");
        assert!(x.contains("zed_one") && !x.contains("cmt set"), "{x}");
        e.ok("-d shapes close --no-save");
    }
    // a comment of one word, on an instruction before a call through a
    // register, reads as IDA's on an argument: a script's, all the same
    e.ok(r#"-d shapes py "
import ida_bytes
E = rda.edit
at = [h for f in rda.ida.functions() for s, t in rda.ida.chunks(f) for h in rda.ida.heads(s, t)
      if not ida_bytes.get_cmt(h, False) and E._argument(h, 'overflow')][0]
ida_bytes.set_cmt(at, 'overflow', False)""#);
    has(&e.ok("-d shapes export"), &[": 1 comment\n", " overflow "]);
}

#[test]
fn what_no_line_tells_holds_a_database() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("dec main");
    // an operand's form, a byte and a label of the C: no line of an export
    // has them, and `rm` keeps the database
    for (py, what) in [
        (
            "import idc; idc.op_dec(rda.names.by_name('main')[0] + 4, 1)",
            "operands' forms",
        ),
        (
            "import ida_bytes; ida_bytes.patch_byte(rda.names.by_name('main')[0], 0x90)",
            "patched bytes",
        ),
        (
            "import ida_hexrays as h; m = h.user_labels_new(); h.user_labels_insert(m, 1, 'out'); h.save_user_labels(rda.names.by_name('main')[0], m)",
            "how the C of 1 function is shown",
        ),
    ] {
        e.ok(&["py", py]);
        let o = e.run("export");
        has(&o.err, &["no line here tells ", what]);
        has(&o.out, &["nothing differs from the baseline"]);
        e.ok("close");
        e.fails("rm hello", 2, &["holds work (", what, "has no line for it"]);
        e.ok("open hello --fresh");
        assert!(!e.run("export").err.contains("no line here"));
        e.ok("dec main");
    }
}

#[test]
fn a_baseline_that_comes_late() {
    // an `open` stopped before the passes, its database saved, a name given
    // and the passes run after: the name is a person's
    let e = Env::new(&["hello"]);
    let stopped = |seen: u8| {
        e.obj("open hello --fresh");
        e.ok(&format!(
            r#"py "
import ida_netnode
for n in (rda.annot.NODE, rda.recover.NODE): ida_netnode.netnode(n).kill()
rda.origin.seen({seen}); 1""#
        ));
        e.ok("close");
        e.ok("sym rename add plus");
        e.ok("close");
        e.obj("open hello");
        e.run("export")
    };
    let o = stopped(1);
    has(&o.out, &[": 1 name\n", " plus\n"]);
    assert!(!o.err.contains("no line here"), "{o:?}");
    // one an older rda saved so: who did what before is unknown, and said
    e.ok("close");
    let o = stopped(0);
    has(
        &o.err,
        &["no line here tells what was done before it had a baseline"],
    );
    e.ok("close");
    e.fails(
        "rm hello",
        2,
        &["holds work (what was done before it had a baseline (`rda export --fresh` tells))"],
    );
}

#[test]
fn imported_symbols_are_no_work() {
    // `sym copy` names a thinned kext's calls into the kernel, and IDA
    // types them by their names: the kernel's, so they hold no database
    // back; a name of a person's on one does
    let e = Env::new(&["thin.o", "kc"]);
    std::fs::copy(e.work().join("thin.o"), e.work().join("again.o")).unwrap();
    e.obj("open thin.o");
    e.ok("sym copy kc");
    e.ok("dec _hello");
    let x = e.ok("export");
    has(
        &x,
        &[
            ": 3 import names\n",
            "\n# other images' symbols (`rda sym copy`)",
            " IOLog\n",
        ],
    );
    let ext = x
        .lines()
        .find(|l| l.ends_with(" _IOLog_0") || l.ends_with(" _IOLog"));
    let ext = ext
        .unwrap_or_else(|| panic!("{x}"))
        .split(' ')
        .nth(2)
        .unwrap();
    let stub = x.lines().find(|l| l.ends_with(" IOLog")).unwrap();
    let stub = stub.split(' ').nth(2).unwrap();
    // a name a person gives one, a symbol's in form too, and a prototype no
    // richer than IDA's are theirs
    for (cmd, counts) in [
        (
            ["sym", "rename", ext, "_my_guess"],
            ": 1 name, 2 import names\n",
        ),
        (
            ["type", "apply", stub, "__int64 f(__int64 a1, int a2)"],
            ": 1 prototype, 3 import names\n",
        ),
    ] {
        e.ok(&cmd);
        has(&e.ok("export"), &[counts]);
        e.ok("undo");
    }
    has(&e.ok("export"), &[": 3 import names\n"]);
    // so are names replayed: nothing there says who gave them
    std::fs::write(e.work().join("thin.rda"), &x).unwrap();
    e.obj("open again.o --name again");
    assert!(!e.ok("-d again batch thin.rda").contains("failed"));
    has(&e.ok("-d again export"), &[": 3 names\n"]);
    // until sym copy finds them the kernel's too (as it does those it gave
    // before it recorded them); a person's stays theirs
    e.ok(&["-d", "again", "sym", "rename", ext, "Logger::write"]);
    e.obj("-d again sym copy kc");
    has(&e.ok("-d again export"), &[": 2 names, 1 import name\n"]);
    e.ok("-d again undo");
    e.ok("-d again undo");
    assert_eq!(e.obj("-d again sym copy kc")["confirmed"], 3);
    has(&e.ok("-d again export"), &[": 3 import names\n"]);
    e.ok("-d again undo");
    // or a kernelcache rda knows has them: an alias's, or the store's copy
    e.ok(&[
        "-d",
        "again",
        "type",
        "apply",
        stub,
        "void IOLog(const char *, ...)",
    ]);
    has(&e.ok("-d again export"), &[": 1 prototype, 3 names\n"]);
    let ws = e.work().join(".rda.toml");
    let was = std::fs::read_to_string(&ws).unwrap();
    std::fs::write(&ws, format!("{was}kc = \"kc\"\n")).unwrap();
    has(
        &e.ok("-d again export"),
        &[": 1 prototype, 3 import names\n"],
    );
    std::fs::write(&ws, &was).unwrap();
    let copy = e.dir.path().join("data/rda/db/kc-12345678");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::copy(e.work().join("kc"), copy.join("kc")).unwrap();
    has(
        &e.ok("-d again export"),
        &[": 1 prototype, 3 import names\n"],
    );
    std::fs::remove_dir_all(&copy).unwrap();
    e.ok("-d again undo");
    e.ok(&["-d", "again", "sym", "rename", ext, "Logger::write"]);
    for db in ["thin", "again"] {
        e.ok(&["-d", db, "close"]);
    }
    std::fs::remove_file(e.work().join("thin.o")).unwrap();
    std::fs::remove_file(e.work().join("again.o")).unwrap();
    let o = e.run("prune --gone --yes -o json");
    let rows: Vec<Json> = serde_json::from_str(&o.out).unwrap();
    assert_eq!(col(&rows, "kind database"), ["database thin"], "{o:?}");
    has(
        &o.err,
        &[
            "kept again (",
            "it holds work (3 names)",
            "\n    sym rename ", // what, for one to see whose it is
            " Logger::write",
        ],
    );
}

/// An export makes every type again whatever its name (C++'s, Rust's, any
/// text), its members' comments on the members they are of, and types that
/// point to each other.
#[test]
fn types_of_any_name_come_back() {
    let e = Env::new(&["shapes", "literals"]);
    e.obj("open shapes");
    // a namespace's, and one within a structure: both are told
    assert_eq!(
        col(
            &e.rows("type create 'namespace geo { struct In { struct Er { int a; } e; }; }'"),
            "name"
        ),
        ["geo::In::Er", "geo::In"]
    );
    e.obj("type field geo::Circle 0x8 radius double");
    for c in [
        // each names the other; a typedef of a structure not made yet; one holding another by its typedef
        "struct a { struct b *next; int n; }; struct b { struct a up; };",
        "struct node; typedef struct node node_t; struct node { node_t *next; }; struct list { node_t first; };",
        "typedef void (*cb)(struct a *, geo::Circle *);",
        "struct user { cb f; geo::Circle c; std::Vec<int, char *> *v; };",
        "enum mode { OFF, ON, /**< it runs */ LAST = 9 };",
        "struct seen { int x; int y; /**< from the top; in rows */ int z; };",
        "struct `(anonymous namespace)::Impl` { `a b` *p; `main.T` *t; int `~x`; int `operator==`; };",
        "struct /*VFT*/ ns::V_vtbl { void (*f)(struct a *); };",
        r"struct `x\`y\\{` { `x\`y\\{` *self; };",
    ] {
        let made = "struct std::Vec<int,char *> { int n; }; struct `a b` { int c; }; struct `main.T` { int d; };";
        if c.starts_with("struct user") {
            e.obj(&["type", "create", made]);
        }
        e.rows(&["type", "create", c]);
    }
    // a name that only backquotes tell from the C around it
    e.fails(
        "type apply main 'int main(q r *i)'",
        2,
        &["what is wrong: `int main(q r *i);`: unknown type q, r\n"],
    );
    e.ok("type apply main 'int main(`(anonymous namespace)::Impl` *i, `a b` *v)'");
    e.ok("lvar retype main v 'geo::Circle *'");
    e.ok("type apply sub_2910 'void f(geo::Circle *this, std::Vec<int,char*> *v)'");
    let cmts = |db: &str, t: &str| -> Vec<Json> {
        let py = format!(
            "import json; t = ida_typeinf.tinfo_t(); t.get_named_type(None, {t:?}); \
             d = ida_typeinf.enum_type_data_t() if t.is_enum() else ida_typeinf.udt_type_data_t(); \
             t.get_enum_details(d) if t.is_enum() else t.get_udt_details(d); \
             print(json.dumps([m.cmt for m in d]))"
        );
        serde_json::from_str(&e.ok(&["-d", db, "py", &py])).unwrap()
    };
    assert_eq!(cmts("shapes", "mode"), ["", "it runs", ""]);
    assert_eq!(cmts("shapes", "seen"), ["", "from the top; in rows", ""]);
    e.ok("export --out notes.rda");
    std::fs::copy(e.work().join("shapes"), e.work().join("again")).unwrap();
    e.obj("open again --name b");
    let replay = e.ok("-d b batch notes.rda");
    assert!(!replay.contains("error"), "{replay}");
    // but for the types declared ahead of their members, and so the order
    let body = |t: &str| -> Vec<String> {
        let ahead = |l: &str| l.starts_with("type create 'struct ") && !l.contains('{');
        let lines = t.lines().filter(|l| !l.starts_with('#') && !ahead(l));
        let mut lines: Vec<String> = lines.map(str::to_string).collect();
        lines.sort();
        lines
    };
    has(&e.file("notes.rda"), &["type create 'struct b;'\n"]);
    let text = body(&e.file("notes.rda"));
    assert_eq!(text.len(), 21, "{text:#?}");
    assert_eq!(body(&e.ok("-d b export")), text);
    assert_eq!(cmts("b", "mode"), ["", "it runs", ""]);
    assert_eq!(cmts("b", "seen"), ["", "from the top; in rows", ""]);
    assert_eq!(
        e.ok("-d b type get ns::V_vtbl"),
        e.ok("type get ns::V_vtbl")
    );
    e.ok("-d b close");

    // every type the programs have, IDA's own among them
    e.obj("open literals --name rust");
    for db in ["shapes", "rust"] {
        let py = r#"
import importlib
m = lambda n: importlib.import_module(rda.__name__ + '.' + n)
X, L, O = m('export'), m('ltypes'), m('origin')
for n in [n for n, _ in L._types()]:
    was = O.one_line(n, L.find(n)); L.type_create({'c': X._declared(n)}); now = O.one_line(n, L.find(n))
    if now != was: print(was, '->', now)
print('done')
"#;
        assert_eq!(e.ok(&["-d", db, "py", py]).trim(), "done");
    }
}

/// Types whose members have types of their own without a name, whose names
/// are C++'s words, or that point to one removed since.
#[test]
fn types_within_types_come_back() {
    let e = Env::new(&["hello", "family.o"]);
    std::fs::copy(e.work().join("hello"), e.work().join("again")).unwrap();
    e.obj("open hello");
    e.obj("open again");
    let make = |c: &str| {
        let rows = e.rows(&["type", "create", c]);
        rows.iter()
            .map(|r| pick(r, "name size replaced"))
            .collect::<Vec<_>>()
    };
    // one of its own has the name IDA gives it: the text's hash
    let own = make("struct T1 { int n; struct { int a, b; } s; };");
    assert_eq!(own[0], "T1 12 -");
    assert!(own[1].starts_with("T1::$") && own[1].ends_with(" 8 -"));
    let of = [
        "struct T3 { int n; union { int z; float w; }; T1 t; };",
        "struct T4 { enum { AA, BB } e; struct { char c; } arr[3]; union { int q; char r; } u; };",
        "struct __cppobj Der : T1 { int extra; };",
        "struct `class` { struct kdev *d; int n; }; struct kdev { `class` *c; int k; };",
        "struct ` lead` { int q; };",
        "struct `U::$E9` { int q; }; struct `ns::$x::y` { int r; };",
        "struct Gone { int g; }; struct UsesGone { Gone *g; int n; };",
        "struct UsesMore { Gone (*of)[4]; void (*put)(Gone); Gone (*get)(int, Gone *); };",
        "enum Neg { NA = -1, NB = 2 }; struct Self { Self *next; };",
        // its virtual table's functions take a `this`
        "class Virt { public: int a; virtual void f(); char c; };",
    ];
    for c in of {
        assert!(!make(c).is_empty(), "{c}");
    }
    // each says whether it was there
    let fresh = "typedef struct fresh_t { int y; } fresh;";
    assert_eq!(make(fresh), ["fresh 4 -", "fresh_t 4 -"]);
    assert_eq!(make(fresh), ["fresh 4 true", "fresh_t 4 true"]);
    // C's own lines, characters, and a type made in the same text
    assert_eq!(
        make(
            "#define BYTES 6 // a { in it\n#pragma pack(push, 1)\nstruct Pkt { char to[BYTES]; int len; };"
        ),
        ["Pkt 10 -"]
    );
    assert_eq!(
        make("enum Tok { OPEN = '{', COMMA = ',', SEMI = ';' };"),
        ["Tok 4 -"]
    );
    assert_eq!(
        make(
            "struct Outer { struct Inner { int a; }; Inner i; }; struct Uses { Outer::Inner *k; };"
        ),
        ["Outer 4 -", "Uses 8 -", "Outer::Inner 4 -"]
    );
    assert_eq!(
        make("struct Pair<int, int> { Pair<int,int> *next; };"),
        ["Pair<int, int> 8 -"]
    );
    // one that is part of others goes with them only, as they would have no
    // size: IDA crashes on a type made of such a one
    make("struct S { int s; }; struct ` h` { S s[2]; }; typedef ` h` H; struct Ptr { S *s; };");
    e.fails(
        "type rm S",
        1,
        &["S is part of  h\n", "`rda type rm S ' h' H`"],
    );
    e.ok(&["type", "rm", "S", " h", "H"]);
    // IDA's window lets it go
    make("struct S { int s; }; struct Hs { S s; };");
    e.ok("py 'ida_typeinf.del_named_type(None, \"S\", ida_typeinf.NTF_TYPE)'");
    let says = "Hs has no size, as a type that was part of it is deleted";
    for one in [
        "struct Of { Hs h; };",
        "struct Of { Hs/**/h; };",
        "struct Of : Self, Hs { int n; };",
        "#define T Hs\nstruct Of { T h; };",
    ] {
        e.fails(&["type", "create", one], 1, &[says]);
    }
    let by_name = "struct Not { int Hs; Hs const *p; void (*f)(Hs); Hs (__cdecl *g)(int); };";
    assert_eq!(make(by_name), ["Not 32 -"]);
    e.fails("lvar retype main v3 Hs", 2, &["'Hs' has no size"]);
    e.fails("lvar retype main v3 void", 2, &["'void' has no size"]);
    assert_eq!(
        make("struct Hs { int n; }; struct Of { Hs h; };"),
        ["Hs 4 true", "Of 4 -"]
    );
    e.ok("type apply main 'int main(Gone *g, char **v)'");
    e.ok("type apply __TMC_END__ Gone");
    e.ok("type rm Gone Gone");

    // `#pragma pack`, which is on no line of the structure's
    let packed = "#pragma pack(push, 1)\nstruct P1 { char c; int n; };\n#pragma pack(2)\nstruct P2 { char c; long n; };\n#pragma pack(pop)";
    assert_eq!(make(packed), ["P1 5 -", "P2 10 -"]);
    assert_eq!(make("struct P0 { char c; int n; };"), ["P0 8 -"]);
    has(
        &e.ok("type get P2 --format c"),
        &["#pragma pack(push, 2)\nstruct P2\n{\n"],
    );
    // one with a part deleted in IDA's window: a name alone, and what comes after it
    make("struct S { int s; }; struct Cut { S s; }; struct Cuts { Cut *c; };");
    e.ok("py 'ida_typeinf.del_named_type(None, \"S\", ida_typeinf.NTF_TYPE)'");

    let o = e.run("export --out notes.rda");
    has(
        &o.err,
        &[
            "Cut: declared only, without members",
            "`void *` or `_UNKNOWN` there is a type that is deleted",
            "__TMC_END__: no line gives its type, which is deleted",
        ],
    );
    assert!(!e.file("notes.rda").contains(" _UNKNOWN\n"));
    has(
        &e.file("notes.rda"),
        &[
            "struct UsesGone { /* 0x0 */ void *g; /* 0x8 */ int n; }",
            "void (*put)(_UNKNOWN);",
            "'int(void *g, char **v)'",
        ],
    );
    let replay = e.ok("-d again batch notes.rda");
    assert!(!replay.contains("error"), "{replay}");
    let types = |db: &str| -> Vec<String> {
        let py = "import importlib\n\
                  m = lambda n: importlib.import_module(rda.__name__ + '.' + n)\n\
                  L, O = m('ltypes'), m('origin')\n\
                  for n in sorted(n for n, _ in L._types()): print(n, L.find(n).get_size(), O.one_line(n, L.find(n)))";
        let all = e.ok(&["-d", db, "py", py]);
        all.lines()
            .filter(|l| !l.starts_with("Gone "))
            .map(str::to_string)
            .collect()
    };
    let (was, now) = (types("hello"), types("again"));
    assert!(was.len() > 20, "{was:#?}");
    for l in was
        .iter()
        .filter(|l| !l.contains('#') && !l.starts_with("Cut "))
    {
        let l = l.replace("__hidden this", "__hidden"); // a name IDA doesn't read back
        assert!(now.contains(&l), "{l} not in {now:#?}");
    }
    has(&e.ok("-d again type get Neg"), &["NA = -1,"]);

    // one of the file's own, that others have: a restore keeps them whole
    std::fs::copy(e.work().join("family.o"), e.work().join("kin.o")).unwrap();
    e.obj("open family.o");
    e.obj("open kin.o --fresh");
    let part = "IOServiceInterface";
    e.fails(
        &format!("-d family.o type rm {part}"),
        1,
        &["is part of IOService"],
    );
    e.ok(&format!(
        "-d family.o py 'ida_typeinf.del_named_type(None, \"{part}\", ida_typeinf.NTF_TYPE)'"
    ));
    let o = e.run("-d family.o export --out kin.rda");
    has(
        &o.err,
        &["IOService: a type that was part of it is deleted"],
    );
    e.ok("-d kin.o batch kin.rda");
    has(&e.ok("-d kin.o type get IOService"), &[part]);
}

#[test]
fn export_and_restore() {
    let e = Env::new(&["hello"]);
    // whose name's second line would be a command of the export
    let again = "hello_b\npy 1";
    std::fs::copy(e.work().join("hello"), e.work().join(again)).unwrap();
    e.obj("open hello");
    let fresh = e.ok("export");
    assert!(
        fresh.contains("nothing differs from the baseline")
            && fresh.lines().all(|l| l.starts_with('#')),
        "{fresh}"
    );

    // tags: on any address, in fn ls rows, undone like any write
    assert_eq!(
        e.obj("tag add compute decoded math")["tags"],
        json!(["decoded", "math"])
    );
    e.obj("tag add msg todo");
    assert_eq!(
        col(&e.rows("fn ls -f 'tags = decoded'"), "name"),
        ["compute"]
    );
    assert!(!e.rows("fn ls -f 'NOT tags'").is_empty());
    assert_eq!(e.ok("tag ls --count").trim(), "2");
    assert_eq!(e.rows("tag ls todo").len(), 1);
    e.obj("tag rm compute math");
    e.fails("tag rm compute nope", 1, &["its tags: decoded"]);
    e.ok("undo");
    assert_eq!(
        e.obj("tag ls decoded")[0]["tags"],
        json!(["decoded", "math"])
    );
    e.fails("tag add compute 'two words'", 2, &["bad tag"]);

    // what was learned, as commands
    for w in [
        "type create 'struct ring { int head; int tail; }'",
        "type field ring 0x8 buf 'char *'",
        // a member's comment, which IDA prints to the end of the line
        r#"py "t = ida_typeinf.tinfo_t(); t.get_named_type(None, 'ring'); t.set_udm_cmt(0, 'next /* in */ ring'); 1""#,
        // a name with template arguments, used by an older type: exported first
        "type create 'struct Box<int,char> { long a; }'",
        "type field ring 0x10 box 'Box<int, char>'",
        "type apply mul 'int (Box<int,char> *b, int n)'",
        "sym rename add add_two",
        "type apply compute 'int (int x, int y)'",
        r"cmt set main $'line one\nline \'two\''",
        "cmt set compute 'the math' --kind func",
        "cmt set add_two -- '-- TODO'", // no option
        r"cmt set 0x401142 $'last\n'",
    ] {
        e.ok(w);
    }
    // patches: NOPs over one instruction, listed, written into a copy
    assert_eq!(
        pick(&e.obj("patch nop main+0x8"), "was now"),
        "be15000000 9090909090"
    );
    has(&e.ok("dis main+0x8 -n 1"), &["nop"]);
    assert_eq!(pick(&e.rows("patch ls")[0], "size file_offset"), "5 0x11a9");
    e.ok("patch export hello.patched");
    let (a, b) = (
        std::fs::read(e.work().join("hello")).unwrap(),
        std::fs::read(e.work().join("hello.patched")).unwrap(),
    );
    let differ: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
    assert_eq!(differ, (0x11a9..0x11ae).collect::<Vec<_>>());
    e.fails("patch export hello", 2, &["is the input"]);
    // of another file, which can't be written: under a second name neither
    let other = e.work().join("other");
    std::fs::write(&other, [&a[..], b"more"].concat()).unwrap();
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::hard_link(&other, e.work().join("second")).unwrap();
    e.fails("patch export second --input other", 2, &["is the input"]);
    let o = e.run("patch export other.patched --input other");
    has(&o.err, &["is not the file this database was made from"]);
    assert_eq!(
        std::fs::read(e.work().join("other.patched")).unwrap(),
        [&b[..], b"more"].concat()
    );
    e.ok("patch export other.patched --input other"); // again, though `other` can't be written
    std::fs::write(e.work().join("short"), &a[..0x1000]).unwrap();
    let short = "patch export short.patched --input short";
    e.fails(short, 1, &["ends before the patch at 004011a9"]);
    assert!(!e.work().join("short.patched").exists());
    e.obj("patch bytes main+0x8 be16000000");
    e.obj("patch rm main+0x8");
    assert!(e.rows("patch ls").is_empty());
    e.ok("undo");
    // one run: what rda's patches replaced, what they wrote
    let p = &e.rows("patch ls")[0];
    assert_eq!(
        pick(p, "address original patched"),
        "004011a9 be15000000 be16000000"
    );

    let var = e
        .rows("lvar ls main")
        .into_iter()
        .find(|v| v.get("arg").is_none())
        .expect("a local");
    e.obj(&[
        "lvar",
        "rename",
        "main",
        var["name"].as_str().unwrap(),
        "count",
    ]);
    has(
        &e.ok("export --out notes.rda"),
        &["1 patch, 2 types", "1 name, 4 comments, 1 variable, 2 tags"],
    );
    let text = e.file("notes.rda");
    has(
        &text,
        &[
            "patch bytes 004011a9 be16000000\n",
            "type create 'struct ring { /* 0x0 */ int head; /**< next /* in * / ring */ /* 0x4 */ int tail; ",
            "`Box<int,char>` box;",
            "'int(`Box<int,char>` *b, int n)'",
            "'int(int x, int y)'", // IDA 9.5 drops the names of a prototype without one
            "sym rename 00401",
            " add_two\n",
            "type apply 00401",
            "cmt set 00401",
            "$'line one\\nline \\'two\\'' --kind line",
            "--kind func",
            " --kind line -- '-- TODO'\n",
            "lvar rename main ",
            " count\n",
            "tag add 00401",
            " decoded math\n",
        ],
    );
    assert!(
        text.find("struct `Box<int,char>` {").unwrap() < text.find("struct ring {").unwrap(),
        "{text}"
    );
    // a new database of the same binary gets all of it back (opened by
    // another alias: the default stays)
    e.obj(&["open", again, "--name", "b"]);
    let replay = e.ok("-d b batch notes.rda");
    assert!(!replay.contains("failed"), "{replay}");
    let body = |t: &str| {
        t.lines()
            .filter(|l| !l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(body(&e.ok("-d b export")), body(&text));
    has(&e.ok("-d b dec main"), &["count"]);

    // a database without a baseline (opened by an older rda): compared with
    // a fresh analysis of the input instead, which it keeps
    e.ok(r#"-d b py "import ida_netnode; ida_netnode.netnode('$ rda baseline', 0, False).kill(); 1""#);
    e.fails("-d b export", 1, &["export --fresh"]);
    assert_eq!(
        body(&e.ok("-d b export --fresh")),
        body(&text),
        "from a fresh analysis"
    );
    assert_eq!(body(&e.ok("-d b export")), body(&text), "kept");

    // a worker exiting idle saves what changed and checks it, keeping no
    // `.prev`; one whose exit's save went unchecked (another ida-nexus
    // client held the process) leaves the save before it as `.prev`, which
    // the next open puts back when IDA cannot read the new one
    e.ok("-d b close");
    let idb = std::fs::read_dir(e.dir.path().join("data/rda/db"))
        .unwrap()
        .flatten()
        .map(|d| d.path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("hello_b")
        })
        .unwrap()
        .join(format!("{again}.i64"));
    let prev = idb.with_extension("i64.prev");
    assert!(!prev.exists(), "a save rda checked keeps none");
    let damage = |idb: &Path| {
        let mut bytes = std::fs::read(idb).unwrap();
        let id0 = bytes.windows(9).position(|w| w == b"B-tree v2").unwrap() - 19;
        bytes[id0 + 8192..id0 + 2 * 8192].fill(0); // the b-tree's root page
        std::fs::write(idb, &bytes).unwrap();
    };
    e.ok("-d b export --out b.rda"); // remembered: notes name its replay
    let before = e.work().join("before.i64");
    std::fs::copy(&idb, &before).unwrap();
    e.ok("cfg set worker.idle 1 --local");
    e.ok("-d b cmt set main 'written before the idle exit'");
    let t0 = std::time::Instant::now();
    while e.rows("status").iter().any(|r| r["database"] == "b") {
        assert!(t0.elapsed().as_secs() < 90, "b's IDA did not exit idle");
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    assert!(!prev.exists(), "the idle exit's save was checked");
    std::fs::rename(&before, &prev).unwrap(); // as an unchecked exit's leaves it
    damage(&idb);
    let o = e.run("-d b cmt ls");
    assert!(
        o.code == 0 && !o.out.contains("written before the idle exit"),
        "{o:?}"
    );
    has(
        &o.err,
        &[
            "IDA cannot open b's last save",
            "is back in place",
            "`rda -d b batch b.rda --keep-going` replays your last export",
        ],
    );
    assert!(!prev.exists());
    e.ok("cfg unset worker.idle --local");

    // a save IDA cannot read, none before it: its own reason, and a way out
    e.ok("-d b close");
    damage(&idb);
    let err = e.fails(
        "-d b fn ls",
        3,
        &[
            "IDA cannot open",
            "`rda open b --fresh` builds it again",
            ", then `rda -d b batch b.rda --keep-going`",
        ],
    );
    assert!(!err.contains("-> OK"), "{err}");
    let ls = e.rows("ls --check -f 'database = b'");
    assert!(
        ls[0]["check"].as_str().unwrap().starts_with("damaged: "),
        "{ls:?}"
    );
    e.fails("rm b", 2, &["--force deletes it anyway"]);
    // open takes the alias, kexts and all
    let o = e.run("open b --fresh");
    assert!(
        o.code == 0
            && o.err
                .contains("the database is new: `rda -d b batch b.rda --keep-going`"),
        "{o:?}"
    );
    assert_eq!(e.rows("-d b fn ls -f 'name = main'").len(), 1);
    // the damaged save and the replaced database, aside
    assert_eq!(
        pick(&e.rows("ls --check -f 'database = b'")[0], "check aside"),
        "ok 2"
    );
    // an export over a file holding what the database lacks (built again,
    // not replayed) is refused, the file kept, until replayed or --force
    let before = e.file("b.rda");
    e.fails(
        "-d b export --out b.rda",
        2,
        &[
            "b.rda holds 13 settings this database lacks (",
            "`rda -d b batch b.rda --keep-going` puts them back, then export; \
             --force writes the export without them",
        ],
    );
    assert_eq!(e.file("b.rda"), before);
    e.ok("-d b batch b.rda --keep-going");
    e.ok("-d b export --out b.rda");
    // a disk that is full (here, files of 512 bytes at most) leaves it whole
    let before = e.file("b.rda");
    let mut c = e.cmd("-d b export --out b.rda");
    // SAFETY: both calls are async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            let most = libc::rlimit {
                rlim_cur: 512,
                rlim_max: 512,
            };
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            libc::setrlimit(libc::RLIMIT_FSIZE, &raw const most);
            Ok(())
        });
    }
    let o = Env::finish(c, "");
    assert_eq!(o.code, 1, "{o:?}");
    has(&o.err, &["b.rda: File too large"]);
    assert_eq!(e.file("b.rda"), before);
    e.ok("-d b tag rm compute decoded math");
    e.fails(
        "-d b export --out b.rda",
        2,
        &["b.rda holds 1 setting this database lacks (1 tag add; `tag add 00401"],
    );
    e.ok("-d b export --out b.rda --force");
    assert!(!e.file("b.rda").contains("decoded math"));
    std::fs::write(
        e.work().join("other.rda"),
        "# rda export of hello2 (sha256 0123456789abcdef)\ncmt set 401000 x\n",
    )
    .unwrap();
    e.fails(
        "-d b export --out other.rda",
        2,
        &["other.rda is the export of hello2 (sha256 0123456789ab…), another binary: --force"],
    );
}
