//! What an IDA process keeps, for its next command and for the next process:
//! each function's C, and the indexes of the code.

use super::worker::{Store, exits};
use super::{Env, Json, col, has, jsonl, loc_fns};

/// The package moved aside, as an older one: the next command imports it
/// again, a newer package for this IDA, as an upgraded rda's, which retires
/// the older.
pub const UPGRADED: &str = r#"py "import sys; P = rda.__name__; [sys.modules.__setitem__('rda_older' + n[len(P):], sys.modules.pop(n)) for n in [n for n in sys.modules if n == P or n.startswith(P + '.')]]""#;

#[test]
fn an_upgraded_rda_saves_what_the_one_before_changed() {
    // an upgraded rda's first command in a live IDA retires the package
    // there: what that one changed is still saved as the process exits idle
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("cfg set worker.idle 2 --local");
    e.ok("sym rename add sum");
    e.ok(UPGRADED);
    has(&e.ok("fn ls sum"), &["sum"]);
    exits(e.rows("status")[0]["pid"].as_u64().unwrap(), 30);
    has(&e.ok("fn ls sum"), &["sum"]);
}

#[test]
fn a_decompile_leaves_the_c_current() {
    // what Hex-Rays changes as it decompiles (on x64, the gcc_va_list type
    // it sets again in each process) moves the types revision, not the C's;
    // a rename moves both
    let e = Env::new(&["calls"]);
    e.obj("open calls");
    e.ok("close");
    let revs = "py 'H = rda.hooks; [H.types_revision(), H.c_revision()]'\n";
    let out = e.input(
        "batch -",
        &format!("{revs}dec relay\n{revs}sym rename ring ring2\n{revs}"),
    );
    assert_eq!(out.code, 0, "{out:?}");
    let r: Vec<Vec<u64>> = out
        .out
        .split("# ")
        .filter(|b| b.starts_with("py "))
        .map(|b| serde_json::from_str(b.lines().nth(1).unwrap()).unwrap())
        .collect();
    assert!(
        r[1][0] > r[0][0] && r[1][1] == r[0][1] && r[2][0] > r[1][0] && r[2][1] > r[1][1],
        "{r:?}"
    );
}

#[test]
fn a_write_to_one_function_makes_its_c_again() {
    // a local variable's name and a function's comment change one
    // function's C, with no event the hooks count: the next search shows
    // them, decompiling that function alone (5 minutes for a firmware's
    // whole C, after an agent's `lvar retype`); a name or a prototype
    // shows in its callers' C too: theirs, not every function's
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    has(&e.ok("find c compute"), &["compute"]);
    let made = || {
        let n = e.ok(r#"py 'rda.ctext._cache["added"]'"#);
        n.trim().parse::<u64>().unwrap()
    };
    // what Hex-Rays changes as it decompiles a function (here, as if it
    // guessed add's prototype anew) shows in the C of its callers made
    // before: theirs is made again (`ctext._settle`): the drop's mark, then
    // add's and compute's C
    let first = made();
    e.ok(r#"py 'import ida_idaapi, ida_name; rda.hooks._settled.append(ida_name.get_name_ea(ida_idaapi.BADADDR, "add")); 1'"#);
    has(&e.ok("find c compute"), &["compute"]);
    assert_eq!(made() - first, 3);
    let before = made();
    e.ok("lvar rename compute v2 total7");
    has(&e.ok("find c total7"), &["total7 = add(a1, a2);"]);
    // the write's mark, then compute's C
    assert_eq!(made() - before, 2);
    e.ok("cmt set compute kept-c-note --kind func");
    has(&e.ok("find c kept-c-note"), &["// kept-c-note"]);
    has(&e.ok("dec compute"), &["// kept-c-note"]);
    assert_eq!(made() - before, 4);
    // an argument's name is the function's prototype: compute's C and its
    // caller's (main)
    e.ok("lvar rename compute a1 first");
    has(&e.ok("find c first"), &["compute(int first, int a2)"]);
    assert_eq!(made() - before, 7);
    // a rename: add's C and its caller's (compute)
    e.ok("sym rename add add2");
    has(&e.ok("find c add2"), &["total7 = add2(first, a2);"]);
    assert_eq!(made() - before, 10);
    // a prototype applied: the same
    e.ok("type apply add2 'long add2(int x, int y)'");
    has(&e.ok("find c add2"), &["add2(int x, int y)"]);
    assert_eq!(made() - before, 13);
    // an import's name: its stub's C (`return qa_printf(format);`), and
    // through the stub, its callers' (main)
    e.ok("sym rename printf qa_printf");
    has(&e.ok("find c qa_printf"), &["return qa_printf(format);"]);
    assert_eq!(made() - before, 16);
    // what no search made again matches what decompiling it shows now
    let kept = e.ok(
        r#"py 'sorted((hex(f), [t for _, t in v]) for f, v in rda.ctext._cache["lines"].items())'"#,
    );
    e.ok(r#"py 'rda.ctext._cache["rev"] = None; 1'"#);
    e.ok("find c add2");
    let fresh = e.ok(
        r#"py 'sorted((hex(f), [t for _, t in v]) for f, v in rda.ctext._cache["lines"].items())'"#,
    );
    assert_eq!(kept, fresh);
}

#[test]
fn a_prototype_its_own_decompile_changes_makes_a_functions_c_again() {
    // the C was made with the guess before: what decompiling it gives next
    // may differ (43 of a kext's 2,715 functions, 9 once these are made
    // again). `compute` gets a wrong guess, which its own decompile alone
    // corrects: made twice, not for ever, and `add`, whose guess stays, once
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("find c compute");
    let log = "import ida_idaapi, ida_name, ida_typeinf as ti
D = rda.decomp
dec, rda.made = D.decompile, []
def logged(f, *a, **k):
    rda.made.append(ida_name.get_name(f))
    return dec(f, *a, **k)
D.decompile = logged
t = ti.tinfo_t()
ti.parse_decl(t, None, 'bool f(bool a, bool b);', ti.PT_SIL)
ti.apply_tinfo(ida_name.get_name_ea(ida_idaapi.BADADDR, 'compute'), t, ti.TINFO_GUESSED)
rda.ctext._cache['rev'] = None";
    e.input("py -", log);
    has(&e.ok("find c compute"), &["compute"]);
    let made = e.ok("py 'print(rda.made.count(\"compute\"), rda.made.count(\"add\"))'");
    assert_eq!(made.trim(), "2 1");
}

#[test]
fn a_searchs_time_left_starts_over_with_what_is_made_again() {
    // a settling round takes the share done back: measured from the first
    // slice still, a build near its end had minutes to go, and the client
    // gave up on it
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    let script = r#"C = rda.ctext
fs = C._scope({"pattern": "x"})
def at(todo, i):
    C._clock["t0"] = C._clock.get("t0", 0) - 10  # 10 s a slice
    return C._progress(fs, todo, i, False)[1]
C._clock.clear()
first = C._progress(fs, fs, 1, False)[1]
few = at(fs, 3)  # a slow one among them says nothing of the rest
C.FEW = 1
C._clock.clear()
C._progress(fs, fs, 1, False)
later = at(fs, len(fs) - 1)
again = at(fs[: len(fs) // 2], 1)
its = at(fs[: len(fs) // 2], 2)
print(first, few, later is not None, again, its is not None)"#;
    assert_eq!(
        e.input("py -", script).out.trim(),
        "None None True None True"
    );
}

#[test]
fn a_global_renamed_or_typed_makes_the_c_that_shows_it_again() {
    // `g_hi` reads a member of `g_box`, never its first byte: a name or a
    // type given to the whole shows in its C all the same, and data given a
    // type doesn't make every function's C again
    let e = Env::new(&["fields"]);
    e.obj("open fields");
    has(&e.ok("find c g_box"), &["main"]);
    let made = || {
        let n = e.ok(r#"py 'rda.ctext._cache["added"]'"#);
        n.trim().parse::<u64>().unwrap()
    };
    let before = made();
    e.ok("type create 'struct crate { int id; short lo, hi; };'");
    e.ok("find c g_box");
    let typed = made();
    assert!(typed - before > 10, "a type made: any C may show it");
    e.ok("type apply g_box 'struct crate'");
    has(&e.ok("find c g_box.hi"), &["g_hi"]);
    e.ok("sym rename g_box g_crate");
    has(&e.ok("find c g_crate.hi"), &["g_hi"]);
    assert_eq!(e.ok("find c g_box -o json").trim(), "[]");
    // each write's mark, and the C of main and g_hi
    assert_eq!(made() - typed, 6);
}

#[test]
fn what_a_functions_c_said_holds_while_the_c_stays() {
    // `xref to STRUCT.member`, `find calls --args` and the like keep what
    // they read in each function's C through other decompiles, and a write
    // drops that of the functions showing it alone
    let e = Env::new(&["fields"]);
    e.obj("open fields");
    e.ok("type create 'struct flags { unsigned ready : 1; unsigned mode : 3; unsigned level : 4; unsigned char tag; };'");
    e.ok("type apply mode_of 'int (struct flags *f)'");
    e.ok("type apply set_mode 'void (struct flags *f, int m)'");
    let rows = e.rows("xref to flags.mode");
    assert_eq!(loc_fns(&rows), ["mode_of", "set_mode"]);
    e.ok("find calls mode_of --args");
    let held = || {
        let out = e.ok(
            r#"py '[(len(R), R.current(), len(R)) for R in (rda.fields._rows, rda.callargs._made)]'"#,
        );
        serde_json::from_str::<Vec<(usize, bool, usize)>>(out.trim()).unwrap()
    };
    let first = held();
    let (read, calls) = (first[0].2, first[1].2);
    assert!(read >= 2 && calls == 1, "{first:?}");
    e.ok("dec mode_of set_mode frame_dummy");
    assert_eq!(held(), [(read, true, read), (1, true, 1)]);
    // hi_of's name shows in its C and main's: main's call of mode_of goes
    e.ok("sym rename hi_of high_of");
    let after = held();
    assert!(!after[1].1 && after[1].2 == 0, "{after:?}");
    assert_eq!(after[0], (read, true, read));
    e.ok("sym rename mode_of the_mode");
    let rows = e.rows("xref to flags.mode");
    assert_eq!(loc_fns(&rows), ["the_mode", "set_mode"]);
    // a member's name shows in any C
    e.ok("type field flags 0x1 label 'unsigned char'");
    let after = held();
    assert_eq!((after[0].1, after[0].2), (false, 0), "{after:?}");
    // a function that runs on into the next one: its C calls it
    let runs_on = e.ok(r#"py "
import ida_funcs
f = rda.target.resolve('the_mode')
hs = list(rda.ida.heads(f, rda.ida.func_end(f)))
m = hs[len(hs) // 2]
ida_funcs.set_func_end(f, m), ida_funcs.add_func(m)
f in rda.hooks.referrers(m)""#);
    assert_eq!(runs_on.trim(), "true");
}

/// Counts, in the process it runs in first, the instructions `find insn`
/// prints and the runs of them `find const` decodes.
const COUNT: &str = "C = rda.codeindex
C.printed = C.decoded = 0
O = rda.operands.Operands
text, add = C.text, O.add
def one(*a):
    C.printed += 1
    return text(*a)
def run(*a):
    C.decoded += 1
    return add(*a)
C.text, O.add = one, run
1
";

#[test]
fn a_function_out_of_time_is_tried_again() {
    // Hex-Rays gave up on a function in the time one command had: said, and
    // the next command, which may have longer, reads it
    let e = Env::new(&["fields"]);
    e.obj("open fields");
    e.ok("type create 'struct flags { unsigned ready : 1; unsigned mode : 3; };'");
    e.ok("type apply mode_of 'int (struct flags *f)'");
    e.ok("type apply set_mode 'void (struct flags *f, int m)'");
    let late = "import importlib
F = importlib.import_module(rda.__name__ + '.fields'); D = F.decompile
def late(f, **k):
    F.decompile = D
    raise rda.err.Err('decompile_timeout', 'gave up')
F.decompile = late
1
";
    std::fs::write(e.work().join("late.py"), late).unwrap();
    let find = "xref to flags.mode";
    let o = e.input("batch -", &format!("py -F late.py\n{find}\n{find}\n"));
    has(
        &o.err,
        &["1 function not read, Hex-Rays gave up in the time it had"],
    );
    let of: Vec<usize> = o
        .out
        .split("# ")
        .map(|b| b.matches("\"from\"").count())
        .collect();
    let (short, whole) = (of[of.len() - 2], of[of.len() - 1]);
    assert!(short < whole && whole == e.rows(find).len(), "{o:?}");
    // tried again only for much longer: a command's time for one function is
    // a little more or less in each
    let tried = e.ok(r#"py "
D, f = rda.decomp, rda.names.by_name('mode_of')[0]
import ida_hexrays
def said(ms):
    ida_hexrays.clear_cached_cfuncs(); D._current_gave_up(); D._gave_up[f] = 54000
    was, D._budget = D._budget, lambda: ms
    try: return D.decompile(f) is not None
    except rda.err.Err as x: return x.code
    finally: D._budget = was
[said(54001), said(60000), said(90000)]""#);
    assert_eq!(
        serde_json::from_str::<Json>(&tried).unwrap(),
        serde_json::json!(["decompile_timeout", "decompile_timeout", true])
    );
}

#[test]
fn an_index_read_back_is_of_the_code_as_it_is() {
    // a build's next slice, IDA's analysis having changed the code since the
    // last: what the disk has is of the code before, and no log says more
    let e = Env::new(&["fields"]);
    e.obj("open fields");
    e.rows("find const 0x12345678");
    e.ok("close");
    let kept = e.ok(r#"py "
C, H = rda.codeindex, rda.hooks
C.spans('operands')
before = sorted(C._cache['kept'])
H._rev['insns'] += 1
C._refresh(True)
[before, sorted(C._cache['kept'])]""#);
    let kept: (Vec<String>, Vec<String>) = serde_json::from_str(&kept).unwrap();
    assert!(kept.0.contains(&"operands".into()), "{kept:?}");
    assert!(kept.1.is_empty(), "{kept:?}");
}

#[test]
fn an_export_whose_decompiles_make_a_type() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("lvar cmt compute v2 'the sum'");
    e.ok(r#"py "
import ida_typeinf
A, H = rda.export, rda.hooks
D = A.decompile
def late(f, **k):
    A.decompile = D
    with H.hexrays():
        ida_typeinf.idc_parse_types('struct late_one { int x; };', 0)
    return D(f, **k)
A.decompile = late
1""#);
    let x = e.ok("export");
    has(&x, &[": 1 variable\n", "lvar cmt compute "]);
    assert!(!x.contains("late_one"), "{x}");
}

#[test]
fn a_switch_found_again_is_indexed() {
    // a function made over code already decoded: IDA finds its switch, and
    // no instruction changed
    let e = Env::new(&["switch"]);
    e.obj("open switch");
    let case = || col(&e.rows("find const 0x41313235 -f 'kind = case'"), "loc");
    assert_eq!(case(), ["dispatch+0x28"]);
    e.ok("fn rm dispatch");
    e.ok("py 'import ida_nalt; ida_nalt.del_switch_info(rda.target.resolve(\"dispatch\") + 0x28); 1'");
    assert!(case().is_empty());
    e.ok("fn create dispatch");
    assert_eq!(case(), ["dispatch+0x28"]);
    // the idle exit's save writes the index from its own thread
    let kept = e.ok(r#"py "
import threading
C, out = rda.codeindex, []
C.build(C.spans('operands'), 'operands')
t = threading.Thread(target=lambda: out.append(C._snapshot('operands') is not None))
t.start(); t.join()
out[0]""#);
    assert_eq!(kept.trim(), "true");
}

#[test]
fn what_functions_access_is_kept_for_the_next_process() {
    // `xref to '*($p + N)'` reads every function's instructions, two minutes
    // on a large library: once for a save, but for what changed since
    let e = Env::new(&["masks.o"]);
    e.obj("open masks.o");
    let ask = "xref to '*($p + 0x480)' --all";
    let all = e.rows(ask);
    assert_eq!(all.len(), 10, "{all:?}");
    let count = r#"py "
A = rda.addrs
A.n, A.one = 0, A.a64.analyse
def count(f, callees):
    A.n += 1
    return A.one(f, callees)
A.a64.analyse = count
1""#;
    let read = || {
        e.ok("py 'n, rda.addrs.n = rda.addrs.n, 0; n'")
            .trim()
            .to_string()
    };
    let form = "py \"import ida_bytes; ida_bytes.op_dec(rda.target.resolve('by_null') + 8, 2)\"";
    e.ok("close");
    e.ok(count);
    assert_eq!((e.rows(ask), read()), (all.clone(), "0".into()));
    // an operand's form changed: its function alone
    e.ok(form);
    assert_eq!((e.rows(ask), read()), (all.clone(), "1".into()));
    // a prototype changes no instruction; a function that never returns ends its callers
    e.ok("type apply by_null 'void f(char *, int)'");
    assert_eq!((e.rows(ask), read()), (all.clone(), "0".into()));
    let ends = "import ida_funcs as F; f = F.get_func(rda.target.resolve('by_none')); \
                f.flags |= F.FUNC_NORET; F.update_func(f)";
    e.ok(&["py", ends]);
    assert_eq!((e.rows(ask), read()), (all.clone(), "1".into()));
    // and by the next process, when nothing asked before the save
    e.ok(&form.replace("op_dec", "op_hex"));
    e.ok("close");
    e.ok(count);
    assert_eq!((e.rows(ask), read()), (all.clone(), "1".into()));
    // a reference only a script makes: IDA has no event for it
    e.ok("py \"import ida_xref; f = rda.target.resolve; ida_xref.del_cref(f('by_first') + 8, f('by_first'), 0)\"");
    let once = e.rows("xref to '*($p + 0x480)' --all -f 'function = by_first'");
    assert_eq!(
        (once[0]["expr"].as_str(), read()),
        (Some("X0+0x480"), "1".into())
    );
    e.ok("py \"import ida_xref; f = rda.target.resolve; ida_xref.add_cref(f('by_first') + 8, f('by_first'), ida_xref.fl_JN)\"");
    assert_eq!((e.rows(ask), read()), (all.clone(), "1".into()));
    // what the call before a large frame is, its name says
    e.ok("sym rename ___chkstk_darwin helper");
    let without = e.rows(ask);
    assert_eq!(without.len(), 9, "{without:?}");
    read();
    e.ok("sym rename helper ___chkstk_darwin");
    assert_eq!(e.rows(ask), all);
    read();
    // what one process read and the next didn't ask about stays kept
    let small = "py \"k = rda.persist._kinds; k['accesses'] = (*k['accesses'][:2], 4)\"";
    e.ok(small);
    e.ok("save");
    e.ok("close");
    e.ok(count);
    e.ok(small);
    e.ok(&form.replace("by_null", "by_bounds"));
    e.ok("xref to '*($p + 0x480)' --all -f 'function = by_bounds'");
    assert_eq!(read(), "1");
    e.ok("save");
    e.ok("close");
    e.ok(count);
    assert_eq!((e.rows(ask), read()), (all.clone(), "0".into()));
    // the functions changed: every one
    e.ok("fn rm by_bounds");
    let fewer = e.rows(ask);
    assert_eq!(fewer.len(), 9, "{fewer:?}");
    let n: usize = read().parse().unwrap();
    assert_eq!(n, e.rows("fn ls").len());
    e.ok("close");
    e.ok(count);
    assert_eq!((e.rows(ask), read()), (fewer, "0".into()));
}

/// Those counts, and whether the indexes hold what ones built anew do.
const SAME: &str = "C = rda.codeindex
def all():
    clean = lambda m: {v: sorted(x) for v, x in m.items() if x}
    return [
        (k, list(s.heads), list(map(s.texts.__getitem__, range(len(s.heads)))), [clean(m) for m in s.operands.packed()])
        for k, s in sorted(C._cache['segs'].items())
    ]
counts = [C.printed, C.decoded]
C._refresh()
now = all()
C._cache.clear()
C.spans('text')
[*counts, now == all()]
";

#[test]
fn the_codes_indexes_hold_until_the_code_changes() {
    // `find insn`'s and `find const`'s index, 17 s each on a kernelcache:
    // through decompiles and writes (the lines they show in redone), and on
    // disk past the IDA process, for its save and the next ones
    let e = Env::new(&["fields"]);
    std::fs::write(e.work().join("count.py"), COUNT).unwrap();
    std::fs::write(e.work().join("same.py"), SAME).unwrap();
    e.obj("open fields");
    e.ok("close");
    // the count of lines a command prints, runs it decodes, and whether
    // the indexes are right; the last command's rows before
    let run = |commands: &str| -> (Vec<Json>, u64, u64) {
        let out = e.input(
            "batch -",
            &format!("py -F count.py\n{commands}\npy -F same.py\n"),
        );
        assert_eq!(out.code, 0, "{out:?}");
        let blocks: Vec<&str> = out.out.split("# ").collect();
        let last = blocks[blocks.len() - 1].lines().nth(1).unwrap();
        let v: (u64, u64, bool) = serde_json::from_str(last).unwrap();
        assert!(v.2, "the indexes differ from ones built anew: {out:?}");
        let rows = blocks[blocks.len() - 2].lines().skip(1).collect::<Vec<_>>();
        (jsonl(&rows.join("\n")), v.0, v.1)
    };
    let find = "find const 0x12345678\nfind insn g_box";
    // (no `rda py` in this process: what one changes is unknown, so its
    // indexes are for no save)
    assert_eq!(e.rows("find insn g_box").len(), 1);
    assert_eq!(e.rows("find const 0x12345678").len(), 1);
    e.ok("close --no-save");
    // the next process reads them; writes redo the lines they show in, and
    // no instruction is decoded again: a name, a prototype (its function's
    // variables), data given a type, decompiles
    let (rows, printed, decoded) = run(&format!(
        "{find}\nsym rename g_box g_crate\ntype apply hi_of 'int hi_of(void *b)'\n\
         type create 'struct crate {{ int id; short lo, hi; }};'\ntype apply g_crate 'struct crate'\n\
         dec main g_hi\nfind const 0x12345678\nfind insn g_crate"
    ));
    // (`g_crate.id`, and `g_crate.hi` where it was `word_404026`)
    assert_eq!(rows.len(), 2, "{rows:?}");
    // (the structure's members show in operands: the text is made again)
    assert!(decoded == 0 && printed > 0, "{printed} {decoded}");
    e.ok("close");
    // (the one line printed: the constant's row)
    let (rows, printed, decoded) = run("find const 0x12345678\nfind insn g_crate");
    assert!(
        rows.len() == 2 && printed == 1 && decoded == 0,
        "{printed} {decoded}"
    );
    // a save by a process that searched nothing: with that process's edits
    e.ok("close");
    e.ok("sym rename g_crate g_case");
    e.ok("close");
    let (rows, printed, decoded) = run("find const 0x12345678\nfind insn g_case");
    assert!(rows.len() == 2 && decoded == 0, "{rows:?} {decoded}");
    assert!((1..20).contains(&printed), "{printed}");
    // kept for the save there is: prune leaves them
    e.ok("close");
    has(&e.ok("prune"), &["nothing to prune"]);
    // other instructions: both are made again
    e.ok("patch bytes mode_of 9090");
    e.ok("close");
    let (rows, printed, decoded) = run("find const 0x12345678\nfind insn nop");
    assert!(
        rows.iter()
            .any(|r| r["loc"].as_str().unwrap().starts_with("mode_of")),
        "{rows:?}"
    );
    assert!(printed > 100 && decoded > 0, "{printed} {decoded}");
}

/// `hello` open, its IDA process gone 2 s after each command, and the C of
/// every function made once and kept on disk by the first of them: where
/// it is kept.
fn kept_c(e: &Env) -> std::path::PathBuf {
    e.obj("open hello");
    e.ok("cfg set worker.idle 2 --local");
    let (first, _) = search(e, "compute");
    assert_eq!(first, ["compute", "main"]);
    idle(e);
    e.dir.path().join("cache/rda/ctext")
}

/// Wait for the idle process to exit.
fn idle(e: &Env) {
    exits(e.rows("status")[0]["pid"].as_u64().unwrap(), 60);
}

/// A search's functions (once each), and how many functions this process
/// decompiled besides what it read from disk (one more than it made when
/// it read none), in one batch after `before`: one process.
fn search_after(e: &Env, before: &str, pattern: &str) -> (Vec<String>, String) {
    let out = e.input(
        "batch -",
        &format!(
            "{before}find c {pattern}\npy 'T = rda.ctext._cache; T[\"added\"] - T[\"written\"]'\n"
        ),
    );
    assert_eq!(out.code, 0, "{out:?}");
    let blocks: Vec<&str> = out.out.split("# ").collect();
    let blocks = &blocks[blocks.len() - 2..];
    let mut fns: Vec<String> = blocks[0]
        .lines()
        .skip(1)
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["function"]
                .as_str()
                .unwrap()
                .into()
        })
        .collect();
    fns.sort();
    fns.dedup();
    (fns, blocks[1].lines().nth(1).unwrap().trim().to_string())
}

fn search(e: &Env, pattern: &str) -> (Vec<String>, String) {
    search_after(e, "", pattern)
}

/// What a search for `compute` finds in C read from disk.
fn read() -> (Vec<String>, String) {
    (vec!["compute".into(), "main".into()], "0".into())
}

#[test]
fn find_c_keeps_its_c_past_the_process() {
    // the C of every function, written as the idle process exits (its
    // database then the save on disk), read back by the next process that
    // opens that save while nothing the C shows changed; after a change,
    // the C of the new save
    let e = Env::new(&["hello"]);
    let kept = kept_c(&e);
    // a search alone saves nothing as the process exits, so the next
    // process's save has none of the guesses Hex-Rays made building the C:
    // its decompiles make them again (here, as if it guessed add's
    // prototype anew), and the C read back stays, settled as it was built
    assert_eq!(
        search_after(
            &e,
            r#"dec main
find c zzz
py 'import ida_idaapi, ida_name; rda.hooks._settled.append(ida_name.get_name_ea(ida_idaapi.BADADDR, "add")); 1'
"#,
            "compute"
        ),
        read()
    );
    // rda close saves, and the C goes to disk for that save; a write, then
    // a close without saving: the save there is keeps its C
    e.ok("close");
    assert_eq!(search(&e, "compute"), read());
    e.ok("sym rename add add3");
    has(&e.ok("close --no-save"), &["without saving"]);
    assert_eq!(search(&e, "compute"), read());
    e.fails("fn get add3", 1, &["add3"]);
    idle(&e);
    assert_eq!(std::fs::read_dir(&kept).unwrap().count(), 1);
    // a write before a new process's first search: the C kept for its
    // save is read, and the functions showing the write made again
    assert_eq!(
        search_after(&e, "sym rename add add9\n", "add9"),
        (vec!["add9".into(), "compute".into()], "3".into())
    );
    idle(&e);
    // the C a close left for its save, unstamped (its check failed, it was
    // killed), is no later close's
    let meta = std::fs::read_dir(&kept)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("meta.json");
    let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&meta).unwrap()).unwrap();
    m["stamp"] = serde_json::Value::Null;
    m["pending"] = "another close".into();
    std::fs::write(&meta, m.to_string()).unwrap();
    e.ok("sym rename add9 add7");
    e.ok("close");
    let (fns, made) = search(&e, "add7");
    assert!(fns == ["add7", "compute"] && made != "0", "{fns:?} {made}");
    idle(&e);
    // kept for the save there is: `rda prune` leaves it
    has(&e.ok("prune"), &["nothing to prune"]);
    assert_eq!(std::fs::read_dir(&kept).unwrap().count(), 1);
    assert_eq!(search(&e, "compute"), read());
    idle(&e);
}

#[test]
fn find_c_keeps_its_c_past_what_hex_rays_changes() {
    let e = Env::new(&["hello"]);
    let kept = kept_c(&e);
    let store = Store::of(&e);
    // what Hex-Rays changes as it decompiles: read back after a decompile,
    // and no change, so a process that only decompiled saves nothing as it
    // exits
    assert_eq!(search_after(&e, "dec main\n", "compute"), read());
    idle(&e);
    let t = store.saved();
    e.ok("dec compute");
    idle(&e);
    assert_eq!(store.saved(), t);
    has(&e.ok("prune"), &["nothing to prune"]);
    assert_eq!(search(&e, "compute"), read());
    idle(&e);
    // what settling drops of a search out of its scope, after a save wrote
    // the C, is no longer the process's C: the next process makes it again
    // rather than read the C from before
    std::fs::remove_dir_all(&kept).unwrap();
    let out = e.input(
        "batch -",
        r#"find c zzz
save
py 'import ida_idaapi, ida_name; rda.hooks._settled.append(ida_name.get_name_ea(ida_idaapi.BADADDR, "add")); 1'
find c zzz -f 'function ~ main'
"#,
    );
    assert_eq!(out.code, 0, "{out:?}");
    idle(&e);
    assert_eq!(search(&e, "compute"), (read().0, "2".into()));
    idle(&e);
    // a function Hex-Rays gave up on in its time: kept as such, not tried
    // again by the next process (an agent's 60 s each time, for one it
    // never settles)
    let gave_up = r#"py "import ida_name; D = rda.decomp; D._current_gave_up(); D._gave_up[ida_name.get_name_ea(0xFFFFFFFFFFFFFFFF, 'mul')] = 10**9; 1"
"#;
    std::fs::remove_dir_all(&kept).unwrap(); // the C made again, mul tried
    let (fns, made) = search_after(&e, &format!("{gave_up}find c zzz\n"), "compute");
    assert!(fns == ["compute", "main"] && made != "0", "{fns:?} {made}");
    idle(&e);
    let o = e.input(
        "batch -",
        "find c compute\npy 'sorted(rda.decomp.gave_up().values())'\n",
    );
    has(
        &o.err,
        &[
            "1 function was not searched: Hex-Rays gave up in the time it had",
            ": mul",
        ],
    );
    has(&o.out, &["[1000000000]"]);
    assert_eq!(search(&e, "compute"), read());
    idle(&e);
}

#[test]
fn find_c_makes_its_c_again_after_a_write() {
    let e = Env::new(&["hello"]);
    let kept = kept_c(&e);
    let store = Store::of(&e);
    // what Hex-Rays keeps with no IDB event (a local variable's name, a
    // function's comment): after the C was read back, made again; across
    // an idle exit, made again by the next process
    let (fns, made) = search_after(
        &e,
        "find c compute\nlvar rename compute v2 total7\n",
        "total7",
    );
    assert!(fns == ["compute"] && made != "0", "{fns:?} {made}");
    idle(&e);
    assert_eq!(search(&e, "total7"), (vec!["compute".into()], "0".into()));
    idle(&e);
    e.ok("cmt set compute kept-c-note --kind func");
    idle(&e);
    let (fns, made) = search(&e, "kept-c-note");
    assert!(fns == ["compute"] && made != "0", "{fns:?} {made}");
    idle(&e);
    // a rename, saved as the process exits: the C made again, with the
    // new name, and kept for that save
    e.ok("sym rename compute sum2");
    idle(&e);
    let (fns, made) = search(&e, "sum2");
    assert!(fns == ["main", "sum2"] && made != "0", "{fns:?} {made}");
    idle(&e);
    assert_eq!(
        search(&e, "sum2"),
        (vec!["main".into(), "sum2".into()], "0".into())
    );
    idle(&e);
    // a save the C was not written for (another tool's, a copy put back):
    // made again; `rda prune` deletes the C kept for the save before
    std::fs::File::options()
        .append(true)
        .open(store.0.join("hello.i64"))
        .unwrap()
        .set_modified(std::time::SystemTime::now())
        .unwrap();
    let o = e.rows("prune --yes");
    assert_eq!(col(&o, "kind"), ["c"], "{o:?}");
    assert_eq!(std::fs::read_dir(&kept).unwrap().count(), 0);
    let (fns, made) = search(&e, "sum2");
    assert!(fns == ["main", "sum2"] && made != "0", "{fns:?} {made}");
}
