//! What a busy or stuck IDA process shows, and stopping one: `rda status`'s
//! state, a waiting command's error, the keeper's stop, `close --force`.
//!
//! A stuck IDA is made with `rda py` taking a lock it holds: its main
//! thread waits on a futex, using no CPU and answering nothing, as one
//! stuck in IDA or ida-nexus does.

use std::path::Path;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use super::{Env, Json, col, has, jsonl, lacks, loc_fns, pick};

const HANG: &str = "import threading; l = threading.Lock(); l.acquire(); l.acquire()";

/// `rda py` hanging IDA's main thread, with `worker.idle` at `idle`.
fn hang(e: &Env, idle: &str) -> Child {
    let mut c = e.cmd(&["--timeout", "0", "py", HANG]);
    c.env("RDA_WORKER_IDLE", idle)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    c.spawn().unwrap()
}

/// Wait up to `secs` for `rda status`'s one row to satisfy `ok`.
#[track_caller]
fn status_until(e: &Env, secs: u64, ok: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
    let t0 = Instant::now();
    loop {
        let rows = e.rows("status");
        if let Some(r) = rows.first()
            && ok(r)
        {
            return r.clone();
        }
        assert!(t0.elapsed().as_secs() < secs, "{rows:?}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[test]
fn a_stuck_worker_says_so_and_stops() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // idle between commands: since when
    let r = e.rows("status");
    assert_eq!(pick(&r[0], "state running"), "idle -", "{r:?}");
    assert!(r[0]["since"].is_string());

    // half of worker.idle (16 s) without CPU, with work waiting, is stuck
    let h = hang(&e, "16");
    let r = status_until(&e, 20, |r| r["state"] == "busy");
    assert_eq!(r["running"], format!("rda --timeout 0 py '{HANG}'"));
    assert_eq!(r["client"], h.id());

    // a command waiting its turn says what it waits for, and gives up at
    // its time
    let o = e.run("--timeout 2 fn get main");
    assert_eq!(o.code, 3, "{o:?}");
    has(
        &o.err,
        &[
            "error: the IDA process (pid ",
            ") was busy for 2 s with another command: it is running `rda --timeout 0 py ",
            &format!("(pid {})", h.id()),
            "tip: run this one when that ends, or wait longer (--timeout SECS",
            "tip: `rda -d hello close --force` stops it now",
        ],
    );

    // stuck: status says so and for how long; a command fails at once
    let r = status_until(&e, 30, |r| r["state"] == "stuck");
    assert!(r["stalled"].is_string(), "{r:?}");
    let t0 = Instant::now();
    let o = e.run("--timeout 60 fn get main");
    assert!(t0.elapsed().as_secs() < 10, "{o:?}");
    assert_eq!(o.code, 3, "{o:?}");
    has(
        &o.err,
        &[
            "its main thread has used no CPU for ",
            ": it is stuck",
            "tip: `rda -d hello close --force` stops it: the database goes back to its last save, ",
        ],
    );
    // its threads' stacks are in the worker's log (at the keeper's next
    // look), the main thread's first
    let t0 = Instant::now();
    while !logs(&e).contains("[rda] IDA process ") && t0.elapsed().as_secs() < 10 {
        std::thread::sleep(Duration::from_millis(250));
    }
    has(
        &logs(&e),
        &[
            "with work waiting on it; its threads:\nThread MainThread (main):",
            "pyexec.py\", line ",
            "File \"<rda py>\", line 1, in <module>\n\nThread ",
        ],
    );

    // after worker.idle stuck, the keeper stops it; the next command
    // reopens the last save and says why
    let t0 = Instant::now();
    while !e.rows("status").is_empty() {
        assert!(t0.elapsed().as_secs() < 40, "still running");
        std::thread::sleep(Duration::from_millis(250));
    }
    let hung = h.wait_with_output().unwrap();
    assert_ne!(hung.status.code(), Some(0));
    let o = e.run("fn get main");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &[
            "/hello.i64 was stopped by rda without saving: its main thread had used no CPU for ",
            "with work waiting, running `rda --timeout 0 py ",
            ": reopened from the last save; what it had not saved is in ",
        ],
    );
}

/// Wait up to `secs` for process `pid` to exit.
#[track_caller]
fn exits(pid: u64, secs: u64) {
    let t0 = Instant::now();
    while std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(t0.elapsed().as_secs() < secs, "pid {pid} still runs");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// `hello`'s store directory: when its save was made, and what it holds.
struct Store(std::path::PathBuf);

impl Store {
    fn of(e: &Env) -> Store {
        Store(
            std::fs::read_dir(e.dir.path().join("data/rda/db"))
                .unwrap()
                .flatten()
                .find(|d| d.file_name().to_string_lossy().starts_with("hello-"))
                .unwrap()
                .path(),
        )
    }

    fn saved(&self) -> std::time::SystemTime {
        std::fs::metadata(self.0.join("hello.i64"))
            .unwrap()
            .modified()
            .unwrap()
    }

    fn files(&self) -> Vec<String> {
        let mut f: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .flatten()
            .map(|d| d.file_name().to_string_lossy().into_owned())
            .collect();
        f.sort();
        f
    }
}

#[test]
fn an_idle_exit_saves_a_change_checked_and_nothing_else() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("cfg set worker.idle 2 --local");
    let store = Store::of(&e);
    let saved = || store.saved();
    let files = || store.files();
    let idle = |cmd: &str| {
        let o = e.ok(cmd);
        let r = e.rows("status");
        exits(r[0]["pid"].as_u64().unwrap(), 30);
        o
    };
    // nothing changed since the save rda checked: no save (the unpacked
    // files go, the save stays as it was)
    let t = saved();
    idle("fn ls main");
    assert_eq!(saved(), t);
    assert_eq!(files(), ["hello", "hello.i64", "hello.i64.used"]);
    // what Hex-Rays changes as rda decompiles is no change: no save
    idle("find c compute");
    assert_eq!(saved(), t);
    // a change after a decompile, in one process: saved and checked as it
    // exits, no previous save left
    let o = e.input("batch -", "dec compute\nsym rename add sum\n");
    assert_eq!(o.code, 0, "{o:?}");
    exits(e.rows("status")[0]["pid"].as_u64().unwrap(), 30);
    assert_ne!(saved(), t);
    assert_eq!(files(), ["hello", "hello.i64", "hello.i64.used"]);
    let t = saved();
    // reopened and only read: no save again
    has(&idle("addr sum"), &["sum"]);
    assert_eq!(saved(), t);
    // a save IDA can't use (one without its root node), twice: it goes
    // aside, the one before comes back, and the next command says so
    e.ok("sym rename sum total");
    idle(r#"py "import ida_netnode; ida_netnode.netnode('Root Node', 0, False).kill()""#);
    assert_eq!(saved(), t);
    let f = files();
    assert!(
        f.len() == 5 && f[2].starts_with("hello.i64.damaged-") && f[3] == "hello.i64.unsaved",
        "{f:?}"
    );
    let o = e.run("fn get sum");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &[
            "/hello.i64 saved it twice as it exited idle, in a form IDA can't use (it opens without its root node: no input file, processor or hashes); that save is in ",
            "/hello.i64.damaged-",
            ", the one before it is back in place, and what changed since is lost: 2 changes to make again: `sym rename sum total`, `py 'import ida_netnode; ",
        ],
    );
    lacks(&o.err, &["died without saving"]);
    e.fails("fn get total", 1, &["total"]);
}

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

/// The worker logs' text (ida-nexus's, with its `database.close_started`
/// events and their `save`).
fn logs(e: &Env) -> String {
    std::fs::read_dir(e.dir.path().join("nexus/logs"))
        .unwrap()
        .flatten()
        .map(|f| std::fs::read_to_string(f.path()).unwrap_or_default())
        .collect()
}

#[test]
fn a_close_without_saving_saves_nothing() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    let store = Store::of(&e);
    e.ok("sym rename add sum");
    e.ok("save");
    let t = store.saved();
    // close --no-save: ida-nexus closes the database without saving (no
    // DBFL_KILL save, no SIGTERM); the unpacked files go, the save stays
    e.ok("sym rename sum total");
    has(&e.ok("close --no-save"), &["without saving"]);
    assert_eq!(store.saved(), t);
    assert_eq!(store.files(), ["hello", "hello.i64", "hello.i64.used"]);
    e.fails("fn get total", 1, &["total"]);
    assert_eq!(e.obj("fn get sum")["name"], "sum");
    // close --force --no-save, the process busy: SIGKILL, never the
    // SIGTERM that saves as it exits
    e.ok("sym rename sum total");
    let h = hang(&e, "1800");
    status_until(&e, 20, |r| r["state"] == "busy");
    let o = e.run("close --force --no-save");
    assert_eq!(o.code, 0, "{o:?}");
    has(&o.out, &["stopped the IDA process on ", " without saving"]);
    drop(h);
    assert_eq!(store.saved(), t);
    e.fails("fn get total", 1, &["total"]);
    // no close saved: each said so in the worker's log
    let l = logs(&e);
    assert!(l.contains(r#""event": "database.close_started""#), "{l}");
    assert!(!l.contains(r#""save": true"#), "{l}");
}

/// The process's exit may throw away the answer to the close that asked
/// for it: it is closed all the same, and saved only if the file says so.
#[test]
fn a_close_whose_answer_is_lost() {
    let e = Env::new(&["hello"]);
    // the server goes on its way (`how`) and never answers
    let lose = |how: &str| {
        e.ok(&["py", &format!(
            "import gc, os, time, ida_nexus._server as S\n\
             s = next(o for o in gc.get_objects() if type(o) is S.NexusHTTPServer)\n\
             was = s._success\n\
             s._success = lambda *a, after_send=None, how=lambda after_send: ({how}, time.sleep(60)), was=was, **k: \
             how(after_send) if after_send else was(*a, **k)\n\
             1"
        )]);
    };
    e.obj("open hello");
    e.ok("sym rename add sum");
    lose("after_send()");
    has(&e.ok("close"), &["closed "]);
    assert_eq!(e.obj("fn get sum")["name"], "sum");
    // one that dies there saved nothing
    e.ok("sym rename sum total");
    lose("os._exit(1)");
    let e1 = e.fails("close", 3, &["did not save", "`sym rename sum total`"]);
    lacks(&e1, &["`sym rename add sum`"]);
    assert_eq!(e.obj("fn get sum")["name"], "sum");
    lose("os._exit(1)");
    has(&e.ok("close --no-save"), &["without saving"]);
}

#[test]
fn close_force() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // an IDA process that takes the usual close gets it
    has(&e.ok("close --force"), &["closed "]);
    assert!(e.rows("status").is_empty());

    // a busy one is stopped, back at its last save; what it had not saved
    // is set aside
    e.ok("sym rename add sum");
    e.ok("save");
    e.ok("sym rename sum total");
    let h = hang(&e, "1800");
    status_until(&e, 20, |r| r["state"] == "busy");
    let t0 = Instant::now();
    let o = e.run("close --force");
    assert!(t0.elapsed().as_secs() < 25, "{:?} {o:?}", t0.elapsed());
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.out,
        &[
            "stopped the IDA process on ",
            " without saving: it was running `rda --timeout 0 py ",
            "; it is back at its last save, ",
            "; what IDA had not saved is in ",
            "/hello.i64.crash-",
            ": 2 changes to make again: `sym rename sum total`, `py 'import threading; ",
        ],
    );
    assert!(e.rows("status").is_empty());
    drop(h);
    let o = e.run("fn get sum");
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!o.err.contains("died"), "set aside already: {o:?}");
    e.fails("fn get total", 1, &["total"]);
}

#[test]
fn a_first_analysis_that_was_killed() {
    // it leaves what IDA unpacked and no save, which IDA refuses to go on
    // from: the next open sets it aside and analyses the file again
    let e = Env::new(&["hello"]);
    let idb = std::path::PathBuf::from(e.obj("open hello")["idb"].as_str().unwrap());
    let left = idb.with_extension("id0");
    let copy = e.dir.path().join("id0");
    std::fs::copy(&left, &copy).unwrap();
    e.ok("close");
    std::fs::remove_file(&idb).unwrap();
    for how in ["open hello", "open hello --fresh"] {
        std::fs::copy(&copy, &left).unwrap();
        let o = e.run(how);
        assert_eq!(o.code, 0, "{o:?}");
        has(
            &o.err,
            &[
                " died without saving: it had no save, so IDA analyses the file again; ",
                "/hello.i64.crash-",
            ],
        );
        assert_eq!(e.obj("fn get main")["name"], "main");
        e.ok("close");
        std::fs::remove_file(&idb).unwrap();
    }
}

#[test]
fn a_start_is_given_up_when_it_stalls() {
    // an IDA process that starts slowly but works is waited for past
    // `timeout.launch`; one that does nothing for that long is stopped, and
    // the database is as it was
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("close");
    let script = |name: &str, text: &str| {
        use std::os::unix::fs::PermissionsExt;
        let p = e.dir.path().join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    let stall = script("stall", "#!/bin/sh\nexec sleep 600\n");
    let slow = script(
        "slow",
        "#!/bin/bash\nend=$((SECONDS + 4)); while ((SECONDS < end)); do :; done\nexec ida-nexus \"$@\"\n",
    );
    let store = Store::of(&e);
    let (saved, files) = (store.saved(), store.files());
    let with = |nexus: &Path| {
        let mut c = e.cmd("fn get main");
        c.env("RDA_TIMEOUT_LAUNCH", "2").env("RDA_NEXUS_CMD", nexus);
        Env::finish(c, "")
    };
    let o = with(&stall);
    assert_eq!(o.code, 3, "{o:?}");
    has(
        &o.err,
        &[
            "was not ready after ",
            "had done nothing for the last 2 s (`timeout.launch`): stopped; its log: ",
        ],
    );
    lacks(&o.err, &["By itself"]); // no doubt about the save: none was read
    assert_eq!((store.saved(), store.files()), (saved, files));
    let o = with(&slow);
    assert_eq!(o.code, 0, "{o:?}");
}

#[test]
fn idle_processes_make_room() {
    // `worker.max` up: the longest idle goes, its changes saved, and a
    // command on it opens it again; one a command runs in stays
    let e = Env::new(&["hello", "hello2", "switch"]);
    e.ok("open hello");
    e.ok("-d hello sym rename compute total");
    e.ok("open hello2");
    e.ok("cfg set worker.max 2 --local");
    let o = e.run("open switch");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &["worker.max is 2: closed the longest idle first, saved: hello\n"],
    );
    assert_eq!(col(&e.rows("status"), "database"), ["hello2", "switch"]);
    let mut busy = e
        .cmd(&["-d", "hello2", "py", "import time; time.sleep(6)"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(1));
    let o = e.run("-d hello fn get total");
    assert_eq!(o.code, 0, "{o:?}");
    has(&o.err, &["closed the longest idle first, saved: switch\n"]);
    assert!(busy.wait().unwrap().success());
}

#[test]
fn a_command_waits_for_a_process_on_its_way_out() {
    // IDA saves and closes as its process exits, and answers nothing
    // meanwhile: `close` waits until it has gone, a command opens it again
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    for next in ["close", "fn get total"] {
        let new = if next == "close" { "total" } else { "all" };
        let old = if next == "close" { "compute" } else { "total" };
        // an exit that takes seconds: IDA's close event waits
        e.ok(&["py", SLOW_EXIT]);
        e.ok(&["sym", "rename", old, new]);
        let mut first = e.cmd("close").stdout(Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        let o = e.run(if next == "close" { next } else { "fn get all" });
        assert_eq!(o.code, 0, "{o:?}");
        assert!(first.wait().unwrap().success());
        assert_eq!(e.obj(&["fn", "get", new])["name"], new);
    }
    // --timeout ends the wait, not the save
    e.ok(&["py", SLOW_EXIT]);
    e.ok("sym rename all compute");
    let o = e.run("--timeout 1 close");
    assert_eq!(o.code, 3, "{o:?}");
    has(&o.err, &["is still saving after ", "it goes on by itself"]);
    assert_eq!(e.obj("fn get compute")["name"], "compute");
}

/// Makes IDA take 4 s to close the database.
const SLOW_EXIT: &str = "
import ida_idp, time
class H(ida_idp.IDB_Hooks):
    def closebase(self):
        time.sleep(4)
        return 0
import builtins
builtins._slow = H()
builtins._slow.hook()
";

#[test]
fn close_force_without_a_record() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // one that keeps no record (an older package's) is stopped as soon:
    // the usual close gets 5 s, SIGTERM 10 s without CPU
    let h = hang(&e, "1800");
    status_until(&e, 20, |r| r["state"] == "busy");
    for f in std::fs::read_dir(e.dir.path().join("cache/rda/workers")).unwrap() {
        std::fs::remove_file(f.unwrap().path()).unwrap();
    }
    let t0 = Instant::now();
    let o = e.run("close --force");
    assert!(t0.elapsed().as_secs() < 25, "{:?} {o:?}", t0.elapsed());
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.out,
        &[
            "stopped the IDA process on ",
            " without saving; it is back at its last save, ",
        ],
    );
    drop(h);
}

#[test]
fn close_force_asks_one_that_works() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // one working (its CPU time grows) gets SIGTERM: it ends its command,
    // saves and exits, and the save is checked
    e.ok("sym rename add total");
    let mut c = e.cmd(&[
        "--timeout",
        "0",
        "py",
        "import time\nt = time.time()\nwhile time.time() - t < 12: pass",
    ]);
    let h = c
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    status_until(&e, 20, |r| r["state"] == "busy");
    let o = e.run("close --force");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.out,
        &[
            "closed ",
            ": the IDA process (pid ",
            ") saved and exited when asked (SIGTERM): it was running `rda --timeout 0 py ",
            "; it is using CPU",
        ],
    );
    drop(h);
    assert_eq!(e.obj("fn get total")["name"], "total");
}

/// ida-nexus's deadline (`_interrupt_active`) holding its lock as a call
/// returns: the main thread waits for the lock in `call_function`'s
/// `finally`, and without rda's guard gets the interrupt as it takes it,
/// keeps the lock and waits on itself (`python/rda/guard.py`).
const RACE: &str = r#"import sys, threading, time
f = sys._getframe()
while type(f.f_locals.get("self")).__name__ != "IDARuntime":
    f = f.f_back
rt = f.f_locals["self"]
import ida_nexus._runtime as R
gen = rt._active_generation

class SlowEvent:
    def __init__(self, e):
        self.e = e
    def set(self):
        time.sleep(0.3)
        self.e.set()
    def is_set(self):
        return self.e.is_set()

rt._active_cancel_event = SlowEvent(rt._active_cancel_event)
err = R.APIError("operation_timeout", "race", status=408)
threading.Thread(target=lambda: (time.sleep(0.05), rt._interrupt_active(gen, "execute", err))).start()
time.sleep(0.1)
1"#;

#[test]
fn an_interrupt_as_a_call_ends() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    for _ in 0..3 {
        let o = e.run(&["--timeout", "30", "py", RACE]);
        assert_eq!((o.code, o.out.trim()), (0, "1"), "{o:?}");
        assert_eq!(e.obj("--timeout 10 fn get main")["name"], "main");
    }
    // an interrupt while the call runs still stops it. Exit 3: it had no
    // turn in its 6 s, on a loaded machine, so there was nothing to stop
    let stopped = (0..5)
        .map(|_| e.run("--timeout 6 py 'while True: pass'"))
        .find(|o| o.code != 3)
        .expect("a turn");
    assert_eq!(stopped.code, 1, "{stopped:?}");
    has(&stopped.err, &["IDA stopped py after 6 s"]);
    assert_eq!(e.obj("fn get main")["name"], "main");
}

/// Work this command's call leaves IDA's main thread, as a kernelcache's
/// `kc_load` leaves its analysis: 4 s of CPU, queued before the call ends.
const AFTER: &str = r#"import threading
import time

import ida_kernwin

queued = threading.Event()


def spin():
    end = time.time() + 4
    while time.time() < end:
        pass
    return 1


def later():
    queued.set()
    ida_kernwin.execute_sync(spin, ida_kernwin.MFF_WRITE)


threading.Thread(target=later, daemon=True).start()
queued.wait()
time.sleep(0.3)
"queued"
"#;

#[test]
fn a_command_waits_for_what_its_own_call_left() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    std::fs::write(e.work().join("after.py"), AFTER).unwrap();
    // `export`'s time is timeout.open's: behind its own batch's work it
    // waits that long, not timeout.call's 1 s, and the note doesn't call
    // it another command
    let mut c = e.cmd("batch -");
    c.env("RDA_TIMEOUT_CALL", "1");
    let o = Env::finish(c, "py -F after.py\nexport --out hello.rda\n");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &[
            "[rda] waiting for the IDA process: it is busy after this command's last call; it is using CPU",
        ],
    );
    assert!(!o.err.contains("another command"), "{o:?}");
    assert!(e.file("hello.rda").starts_with("# rda export of hello"));
    // behind another command's, it waits timeout.call's time
    let mut c = e.cmd("batch -");
    c.env("RDA_TIMEOUT_CALL", "1");
    let o = Env::finish(c, "py -F after.py\n");
    assert_eq!(o.code, 0, "{o:?}");
    let o = e.run_with("export --out again.rda", ("RDA_TIMEOUT_CALL", "1"));
    assert_eq!(o.code, 3, "{o:?}");
    has(
        &o.err,
        &[
            ") was busy for 1 s after another command: it is between calls (the last, `rda batch -` (pid ",
            "tip: run this one when that ends, or wait longer (--timeout SECS",
        ],
    );
}

/// Two commands on a new file, the second as the first one's IDA has begun
/// to make the database, in a data folder reached through a link: one IDA
/// process answers both.
#[test]
fn two_first_commands_share_one_process() {
    let e = Env::new(&["hello"]);
    let top = e.dir.path();
    std::os::unix::fs::symlink("data", top.join("linked")).unwrap();
    let start = || {
        let mut c = e.cmd("-d hello fn ls compute");
        c.env("XDG_DATA_HOME", top.join("linked"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.spawn().unwrap()
    };
    let mut first = start();
    let made = || {
        let Ok(folders) = std::fs::read_dir(top.join("data/rda/db")) else {
            return false;
        };
        folders
            .flatten()
            .any(|d| d.path().join("hello.id0").exists())
    };
    while !made() {
        assert!(first.try_wait().unwrap().is_none(), "no database made");
        std::thread::sleep(Duration::from_millis(1));
    }
    let second = start();
    for child in [second, first] {
        let o = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{err}");
        has(&String::from_utf8_lossy(&o.stdout), &["\"compute\""]);
        assert!(!err.contains("died"), "{err}");
    }
    assert_eq!(e.rows("status").len(), 1);
}

/// Ctrl-C at any moment of a write: it was made and is answered, or it is
/// interrupted and there is nothing of it.
#[test]
fn an_interrupted_write_is_whole_or_not_at_all() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    let at = e.obj("fn get compute")["address"].clone();
    let at = at.as_str().unwrap();
    let stopped = |mut c: Child, after: u64| {
        std::thread::sleep(Duration::from_millis(after));
        // SAFETY: kill takes a pid and a signal.
        unsafe { libc::kill(libc::pid_t::try_from(c.id()).unwrap(), libc::SIGINT) };
        c.wait().unwrap().code()
    };
    let start = |a: &[&str]| {
        let mut c = e.cmd(a.iter().map(|w| (*w).to_string()).collect::<Vec<_>>());
        c.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let name = || e.obj(&["fn", "get", at])["name"].clone();
    for i in 0..24 {
        let (was, new) = (name(), format!("late_{i}"));
        let code = stopped(start(&["sym", "rename", at, &new]), 4 * i);
        let made = code == Some(0);
        assert_eq!(
            name(),
            if made { Json::from(new) } else { was },
            "{i} {code:?}"
        );
    }
    // between a batch's quick commands too: it goes no further
    let lines = "addr main\n".repeat(20_000);
    std::fs::write(e.work().join("many"), lines).unwrap();
    let t0 = Instant::now();
    assert_eq!(stopped(start(&["batch", "many"]), 500), Some(130));
    assert!(t0.elapsed() < Duration::from_secs(10));
}

/// `hello` with three recovery passes to run again. Each says what it does
/// in the file `log`; `slots` waits for the file `go1`, and `rodata`, the
/// last, for `go2`, then fails.
struct Passes(Env);

impl Passes {
    fn new() -> Passes {
        let e = Env::new(&["hello"]);
        e.obj("open hello");
        Passes(e)
    }

    /// The three due once more.
    fn due(&self) {
        let at = |name: &str| self.0.work().join(name);
        for f in ["log", "go1", "go2"] {
            let _ = std::fs::remove_file(at(f));
        }
        let script = r#"
import importlib, os, time
r = importlib.import_module(rda.__name__ + '.recover')
d = r.recorded()
def slow(name, fn):
    def f():
        with open('LOG', 'a') as o: print(name, file=o)
        t, go = time.monotonic(), {'slots': 'GO1', 'rodata': 'GO2'}.get(name, '/')
        while not os.path.exists(go) and time.monotonic() - t < 60: time.sleep(0.02)
        with open('LOG', 'a') as o: print(name, 'done', file=o)
        return 1 / 0 if name == 'rodata' else fn()
    return f
slowed = getattr(r, 'slowed', False)
for i, (n, v, t, fn) in enumerate(r.PASSES):
    if n in ('pointers', 'slots', 'rodata'):
        d['passes'][n] = 0
        if not slowed: r.PASSES[i] = (n, v, t, slow(n, fn))
r.slowed = True
d.pop('failed', None)
r._record(d)
rda._checked.clear()
"#;
        let script = script
            .replace("LOG", at("log").to_str().unwrap())
            .replace("GO", at("go").to_str().unwrap());
        self.0.ok(&["py", &script]);
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.0.work().join("log")).unwrap_or_default()
    }

    fn go(&self, n: u32) {
        std::fs::write(self.0.work().join(format!("go{n}")), "").unwrap();
    }

    /// `command` started, its stderr in the file `err`.
    fn start(&self, command: &str, err: &str) -> Child {
        let f = std::fs::File::create(self.0.work().join(err)).unwrap();
        let mut c = self.0.cmd(command);
        c.stdout(Stdio::null()).stderr(f).spawn().unwrap()
    }

    /// Wait for the file `name` to have `text`.
    #[track_caller]
    fn until(&self, name: &str, text: &str) {
        let (t0, p) = (Instant::now(), self.0.work().join(name));
        let said = || std::fs::read_to_string(&p).unwrap_or_default();
        while !said().contains(text) {
            let late = t0.elapsed() > Duration::from_secs(30);
            assert!(!late, "{name} has no {text:?}: {}", said());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The stderr of `command`, stopped by `signal` once the log has `at`:
    /// twice, as `timeout` does.
    #[track_caller]
    fn stop(&self, command: &str, at: &str, signal: libc::c_int) -> String {
        let mut c = self.start(command, "stopped");
        self.until("log", at);
        for _ in 0..2 {
            // SAFETY: kill takes a pid and a signal.
            unsafe { libc::kill(libc::pid_t::try_from(c.id()).unwrap(), signal) };
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(c.wait().unwrap().code(), Some(130));
        self.0.file("stopped")
    }

    /// `xref to compute` stopped by SIGTERM in `slots`, and the background
    /// process in it: a command started now has to wait for its turn. One
    /// started before that would find IDA free.
    #[track_caller]
    fn goes_on(&self) -> String {
        let err = self.stop("xref to compute", "slots", libc::SIGTERM);
        let t0 = Instant::now();
        while self.log().matches("slots\n").count() < 2 {
            assert!(t0.elapsed() < Duration::from_secs(30), "{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
        err
    }

    /// What goes on in the background, as `rda status` says.
    fn building(&self) -> String {
        let r = self.0.rows("status");
        r[0]["building"].as_str().unwrap_or_default().to_string()
    }

    #[track_caller]
    fn quiet_within(&self, secs: u64) {
        let t0 = Instant::now();
        while !self.building().is_empty() {
            assert!(
                t0.elapsed() < Duration::from_secs(secs),
                "{}",
                self.building()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

const LEFT: &str = "stopped by SIGTERM: the recovery passes go on in the background (pid ";
const WAITS: &str = "waiting for the recovery passes, which go on in the background (pid ";
const QUEUED: &str = "waiting for the IDA process: it is running `rda xref to compute` (pid ";
const FAILED: &str =
    "the recovery pass rodata (read-only data the code writes) stopped on an error";

/// `timeout 60 rda …` sends SIGTERM twice at once. The command ends with a
/// note, its recovery passes go on in the background, and the next command
/// that needs them waits for them: under a `timeout` shorter than they
/// take, each one started them over, for ever. Ctrl-C stops them for good.
#[test]
fn the_passes_sigterm_stops_go_on() {
    let p = Passes::new();
    let e = &p.0;
    let ran = |n: usize| {
        let log = p.log();
        for pass in ["pointers", "slots", "rodata"] {
            assert_eq!(log.matches(&format!("{pass} done")).count(), n, "{log}");
        }
    };
    p.due();
    let err = p.goes_on();
    has(&err, &[LEFT, "error: interrupted"]);
    let b = p.building();
    assert!(b.starts_with("recovery passes"), "{b}");
    // its call gets its turn after `slots`, before the job's next pass
    let mut c = p.start("xref to compute", "waits");
    p.until("waits", QUEUED);
    p.go(1);
    p.until("waits", WAITS);
    p.go(2);
    assert_eq!(c.wait().unwrap().code(), Some(0));
    has(
        &e.file("waits"),
        &["since SIGTERM stopped `rda xref to compute`", FAILED],
    );
    // each to its end once, and those before the signal not again
    ran(1);
    assert_eq!(p.log().matches("pointers\n").count(), 1, "{}", p.log());
    assert_eq!(p.building(), "");

    // nobody waits: the next command says what they said, once
    p.due();
    p.stop("xref to compute", "slots", libc::SIGTERM);
    p.go(1);
    p.go(2);
    p.quiet_within(30);
    // (not one that prints no notes), in another process too
    assert_eq!(e.run("fn get main -q").err, "");
    e.ok("close");
    has(&e.run("fn get main").err, &[FAILED]);
    assert_eq!(e.run("fn get main").err, "");
    e.ok("close");
    assert_eq!(e.run("fn get main").err, "");

    // all of them asked for, and waited for: not run twice
    p.due();
    p.stop("open --recover", "slots", libc::SIGTERM);
    let mut c = p.start("open --recover", "waits");
    p.until("waits", WAITS);
    p.go(1);
    p.go(2);
    assert_eq!(c.wait().unwrap().code(), Some(0));
    has(&e.file("waits"), &[FAILED]);
    ran(1);

    p.due();
    let err = p.stop("xref to compute", "slots", libc::SIGINT);
    assert_eq!(err.trim(), "error: interrupted");
    assert_eq!(p.building(), "");
}

/// `rda close` stops what goes on in the background, and a command waiting
/// for it doesn't take it over. `open --no-recover` stops the passes it
/// declines.
#[test]
fn what_goes_on_after_sigterm_stops() {
    let p = Passes::new();
    let e = &p.0;
    p.due();
    p.go(1);
    p.stop("xref to compute", "rodata", libc::SIGTERM);
    e.ok("open --no-recover");
    assert_eq!(p.building(), "");
    assert!(!p.log().contains("rodata done"), "{}", p.log());

    p.due();
    p.goes_on();
    let mut c = p.start("xref to compute", "waits");
    p.until("waits", QUEUED);
    e.ok("close --no-save");
    assert_eq!(c.wait().unwrap().code(), Some(3));
    has(
        &e.file("waits"),
        &["were stopped, by `rda close` or a signal"],
    );
    assert!(e.rows("status").is_empty());

    // an index, never done here
    let index = "
X = rda.codeindex
def build(sps, need):
    with open('LOG', 'a') as o: o.write('indexing')
    return 'indexing'
X.build = build
"
    .replace("LOG", e.work().join("log").to_str().unwrap());
    e.ok(&["py", &index]);
    let err = p.stop("find insn 'call compute'", "indexing", libc::SIGTERM);
    has(
        &err,
        &["stopped by SIGTERM: what it was building goes on in the background (pid "],
    );
    let t0 = Instant::now();
    while !p.building().starts_with("find insn: indexing") {
        assert!(t0.elapsed() < Duration::from_secs(20), "{}", p.building());
        std::thread::sleep(Duration::from_millis(100));
    }
    e.ok("close --no-save");
    assert!(e.rows("status").is_empty());

    // a script is no build: stopped, it isn't run again. Queued analysis
    // comes before it, in a slice of its own
    std::fs::remove_file(e.work().join("log")).unwrap();
    let script = "
import time
with open('LOG', 'a') as o: print('script', file=o)
while True: time.sleep(0.02)
"
    .replace("LOG", e.work().join("log").to_str().unwrap());
    std::fs::write(e.work().join("s.py"), script).unwrap();
    e.ok("py 'r = rda.recover; r.whole = r.drain; r.drain = lambda over: setattr(r, \"drain\", r.whole)'");
    let err = p.stop("py -F s.py", "script", libc::SIGTERM);
    assert_eq!(err.trim(), "error: interrupted");
    assert_eq!(p.building(), "");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(p.log(), "script\n");
}
