//! Writes, undo and redo.

use super::*;

#[test]
fn writes_and_undo() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");

    // names: exact targets only, one undo point each; the instruction text
    // index, built before the rename, follows renames and undos
    let calls = |name: &str| e.rows(&["find", "insn", &format!("call {name}")]).len();
    assert_eq!(calls("mul"), 1);
    assert_eq!(
        pick(&e.obj("sym rename mul times"), "name old"),
        "times mul"
    );
    has(&e.ok("dis compute"), &["call    times"]);
    assert_eq!((calls("mul"), calls("times")), (0, 1));
    // IDA's name for an address, from an output before a rename: the address
    let at = e.obj("fn get times")["address"]
        .as_str()
        .unwrap()
        .to_uppercase();
    let o = e.run(&["fn", "get", &format!("sub_{at}")]);
    has(&o.err, &["took its address, times now"]);
    assert_eq!(jsonl(&o.out)[0]["name"], "times");
    e.fails("sym rename comput x", 1, &["did you mean compute"]);
    e.fails("sym rename add times", 1, &["times already names"]);
    assert_eq!(e.obj("undo")["undone"], "sym rename mul times");
    has(&e.ok("dis compute"), &["call    mul"]);
    assert_eq!((calls("mul"), calls("times")), (1, 0));
    e.obj("undo --redo");
    has(&e.ok("dis compute"), &["call    times"]);
    assert_eq!(
        col(&e.rows("undo --list"), "write"),
        ["sym rename mul times"]
    );
    // a name as given (IDA 9.5 keeps names verbatim); a database made before
    // 9.5 changes characters it once disallowed: the reply and a note say so
    assert_eq!(
        e.obj("sym rename add 'Sum<int>::of'")["name"],
        "Sum<int>::of"
    );
    e.ok("undo");
    e.ok(r#"py "import ida_name as N; N.real_set = N.set_name; N.set_name = lambda ea, n, f: N.real_set(ea, n.replace('<', '_').replace('>', '_'), f); 1""#);
    let o = e.run("sym rename add 'Sum<int>::of'");
    e.ok("py 'import ida_name as N; N.set_name = N.real_set; 1'");
    assert_eq!(o.code, 0, "{o:?}");
    has(&o.err, &["IDA stored the name as Sum_int_::of"]);
    e.ok("undo");

    // types: C in, C out, field maps, errors that change nothing
    let t = e.rows("type create 'struct pair { int a; int b; }; typedef struct pair pair_t;'");
    assert_eq!(col(&t, "name"), ["pair", "pair_t"]);
    has(&e.ok("type get pair"), &["/* 0x4 */ int b;"]);
    let f = e.obj("type field pair 0x10 next 'struct pair *'")[0].clone();
    let named: Vec<Json> = f["fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m.get("gap").is_none())
        .cloned()
        .collect();
    assert_eq!(col(&named, "offset name"), ["0x0 a", "0x4 b", "0x10 next"]);
    assert_eq!(f["size"], 24);
    // b gone, a gap in its place
    assert_eq!(e.obj("type field pair 0x4 --rm")[0]["members"], 3);
    // a member set again keeps its comment
    e.ok("type create 'struct noted { int a; unsigned lo : 3, hi : 5; };'");
    e.ok(r#"py "t = ida_typeinf.tinfo_t(); t.get_named_type(None, 'noted'); t.set_udm_cmt(0, 'how many'); 1""#);
    has(
        &e.ok("type field noted 0 count 'unsigned int'"),
        &["unsigned int count; ///< how many"],
    );
    // a byte's bit fields go one at a time, the first first
    e.ok("type field noted 4 --rm");
    assert_eq!(member_names(&e, "noted"), ["count", "", "hi"]);
    e.ok("type field noted 4 --rm");
    assert_eq!(member_names(&e, "noted"), ["count"]);
    // a type to delete is named as one to print is
    e.ok("type create 'struct Pair<int,char> { int a; };'");
    let gone = e.rows("type rm 'struct noted' 'Pair<int, char>'");
    assert_eq!(col(&gone, "removed"), ["noted", "Pair<int,char>"]);
    e.fails(
        "type create 'struct bad { int a; foo_t b; };'",
        2,
        &["unknown type foo_t", "nothing changed"],
    );
    assert!(e.rows("type ls bad").is_empty());
    e.fails(
        "type create 'struct bad { Nope<int> *p; };'",
        2,
        &["unknown type Nope<int>"],
    );
    // the last declaration's `;` may be left out, as type get prints none: a
    // round trip
    let t = e.obj("type create 'struct nosemi { long a; int b[3]; }'");
    assert_eq!(pick(&t[0], "name size"), "nosemi 24");
    let printed = e.ok("type get nosemi").replace("nosemi", "nosemi2");
    e.obj(&["type", "create", &printed]);
    assert_eq!(e.obj("type get nosemi2")[0]["size"], 24);
    // __fixed(N) without __at: the members in order, N bytes
    let t = e.obj("type create 'struct __fixed(0x40) fixed64 { int a; char *p; };'");
    assert_eq!(pick(&t[0], "size fixed"), "64 true");
    let fx = e.obj("type get fixed64")[0]["fields"].clone();
    assert_eq!(col(fx.as_array().unwrap(), "offset")[..2], ["0x0", "0x8"]);
    e.fails(
        "type create 'struct __fixed(0x40) mixed { __at(0x10) int a; int b; };'",
        2,
        &["give every member an __at"],
    );
    // C on stdin
    assert_eq!(e.input("type create -", "struct piped { int a; };").code, 0);
    assert_eq!(e.rows("type ls piped").len(), 1);

    // a prototype; fewer parameters than it had, said so
    let a = e.obj("type apply compute 'int (int x, int y)'");
    assert_eq!(a["type"], "int compute(int x, int y)");
    // whose name is a word of IDA's C, which the prototype isn't
    e.ok("sym rename compute __hidden");
    let a = e.obj("type apply __hidden 'int (int x, int y)'");
    assert_eq!(a["type"], "int __hidden(int x, int y)");
    e.ok("undo -n 2");
    let fewer = e.run("type apply compute 'int (int x)'");
    assert!(
        fewer.code == 0 && fewer.err.contains("had 2 parameters"),
        "{fewer:?}"
    );
    e.ok("undo");
    // a call Hex-Rays cannot match with its callee's prototype: why, where,
    // and the prototype to fix
    e.ok("type apply compute 'int (int a, int b, int c, int d, int e, int f, int g, int h, int i, int j)'");
    let err = e.fails(
        "dec main",
        1,
        &[
            "main: call analysis failed at 004011b3",
            "`rda type apply compute ",
        ],
    );
    assert!(!err.contains("main: main"), "{err}");
    e.ok("undo");
    // an undo takes back the process's Hex-Rays settings: set again
    has(&e.ok("dec main"), &["compute(0x15, 0x15)"]);
    // an argument's type is the prototype's: fn get and callers see it
    e.obj("lvar retype compute y char");
    has(
        e.obj("fn get compute")["signature"].as_str().unwrap(),
        &["char y"],
    );
    e.ok("undo");
    // aN: the Nth argument, whatever its name now
    assert_eq!(e.obj("lvar retype compute a2 char")["name"], "y");
    e.ok("undo");
    // an argument renamed: the prototype names it
    assert_eq!(e.obj("lvar rename compute x left")["name"], "left");
    has(
        e.obj("fn get compute")["signature"].as_str().unwrap(),
        &["int left, int y"],
    );
    e.ok("undo");
    has(&e.ok("dec compute"), &["int compute(int x, int y)"]);
    let v = e.rows("lvar ls compute");
    assert_eq!(col(&v, "name arg")[..2], ["x true", "y true"]);
    let local = v.iter().find(|r| r.get("arg").is_none()).unwrap()["name"]
        .as_str()
        .unwrap()
        .to_string();
    e.obj(&["lvar", "rename", "compute", &local, "sum"]);
    assert_eq!(
        pick(&e.obj("lvar retype compute sum int"), "name type"),
        "sum int"
    );
    has(&e.ok("dec compute"), &["int sum;"]);
    e.fails("lvar rename compute summ s", 1, &["did you mean sum"]);
    e.fails(
        &["lvar", "rename", "compute", "sum", ""],
        2,
        &["empty name"],
    );
    // its comment, beside its declaration; '' removes it
    assert_eq!(
        e.obj("lvar cmt compute sum 'both of them'")["comment"],
        "both of them"
    );
    has(&e.ok("dec compute"), &["int sum;", "both of them"]);
    has(&e.ok("export"), &["lvar cmt compute ", " 'both of them'"]);
    assert!(e.obj("lvar cmt compute sum ''").get("comment").is_none());
    assert!(!e.ok("dec compute").contains("both of them"));
    // of two structures passed in two registers each, the one that is named
    e.ok("type create 'struct Mixed { double d; long n; };'");
    e.ok("type apply add 'int add(struct Mixed x, struct Mixed y)'");
    assert_eq!(e.obj("lvar cmt add y 'the second'")["name"], "y");
    has(&e.ok("export"), &["lvar cmt add xmm1_8:rsi@"]);
    for _ in 0..3 {
        e.ok("undo");
    }

    // comments: on an instruction, a function, a line of the C (on the
    // statement holding the address); not IDA's own
    e.obj("cmt set compute+0x8 'adds first'");
    e.obj(&[
        "cmt",
        "set",
        "compute",
        "doubles \x1b[31mthe sum",
        "--kind",
        "func",
    ]);
    let diff = e.ok("diff fn compute add");
    has(&diff, &["-// doubles \\x1b[31mthe sum\n"]); // no color of its own
    let d = e.obj("cmt set compute+0x8 'a note in the C' --kind dec");
    assert_ne!(d["address"], "00401172");
    has(&e.ok("dec compute"), &["// a note in the C"]);
    assert_eq!(col(&e.rows("cmt ls"), "kind"), ["func", "line", "dec"]);
    e.obj("cmt rm compute+0x8");
    assert_eq!(e.rows("cmt ls").len(), 2);
    // on a byte in no item, and on one inside an instruction: on that one
    e.ok("cmt set 0x402000 'no item here'");
    assert_eq!(
        e.obj("cmt set compute+0x3 'inside mov'")["loc"],
        "compute+0x1"
    );
    assert_eq!(
        col(&e.rows("cmt ls -f 'kind = line'"), "loc text"),
        ["compute+0x1 inside mov", "_IO_stdin_used no item here"]
    );
    has(
        &e.ok("export"),
        &[" 'no item here' --kind line", " 'inside mov' --kind line"],
    );
    e.ok("cmt rm 0x402000");
    e.ok("cmt rm compute+0x2");
    assert!(e.ok("cmt ls --all --count").trim().parse::<u32>().unwrap() > 100);

    // an address inside a function is no order to delete it, or to say something of it
    for (write, instead) in [
        ("fn rm compute+0x1", "`rda fn rm compute` deletes that"),
        (
            "cmt set compute+0x1 seldom --kind func",
            "`rda cmt set compute TEXT --kind func` comments on that",
        ),
    ] {
        let o = e.run(write);
        assert_eq!(o.code, 2, "{o:?}");
        has(&o.err, &["is in compute, not its start", instead]);
    }

    // functions; code no function holds is a gap
    assert_eq!(e.obj("fn rm add")["removed"], "add");
    assert!(e.rows("fn ls -f 'name = add'").is_empty());
    let gaps = e.rows("fn gaps -f 'NOT padding'");
    let gap = gaps.iter().find(|g| g["loc"] == "add").expect("add's code");
    assert!(
        gap["first"] == "push rbp" && gap["insns"].as_u64() > Some(3),
        "{gap}"
    );
    assert_eq!(e.obj("fn create add")["name"], "add");
    assert!(e.rows("fn gaps").iter().all(|g| g["loc"] != "add"));

    // the writes outlive the IDA process
    e.ok("close");
    has(&e.ok("dec compute"), &["int sum;"]);
    assert_eq!(e.obj("type get pair")[0]["members"], 3);

    // a killed IDA process: the last save comes back, the rest is kept aside
    e.obj("cmt set main 'never saved'");
    let pid = e.rows("status")[0]["pid"].as_u64().unwrap();
    // SAFETY: a signal to the IDA process this test started
    unsafe { libc::kill(i32::try_from(pid).unwrap(), libc::SIGKILL) };
    std::thread::sleep(std::time::Duration::from_millis(500));
    let o = e.run("cmt ls");
    assert!(o.code == 0 && !o.out.contains("never saved"), "{o:?}");
    has(&o.err, &["died without saving"]);
    let told = o.err.rsplit("is in ").next().unwrap().trim();
    let aside = told
        .strip_suffix(": 1 change to make again: `cmt set main (line)`")
        .unwrap();
    assert!(Path::new(aside).join("hello.id0").is_file(), "{aside}");
}

/// A function IDA ran into the next ones (a branch to code it hadn't made
/// a function yet): `fn get` and `dec` say which entries it holds; the
/// note's repair, `fn rm` and `fn gaps | fn create -`, makes them again,
/// and the `split` pass as the database opens.
#[test]
fn a_function_holding_others() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    let size = |f: &str| e.obj(&["fn", "get", f])["size"].as_u64().unwrap();
    let sizes = (size("add"), size("mul"), size("msg"));
    let (add, compute) = (
        e.obj("fn get add")["address"].clone(),
        e.obj("fn get compute")["address"].clone(),
    );
    let (add, compute) = (add.as_str().unwrap(), compute.as_str().unwrap());
    let merge = format!(
        "import ida_funcs; [ida_funcs.del_func(resolve(n)) for n in ('mul', 'msg')]; \
         ida_funcs.set_func_end(0x{add}, 0x{compute}); 1"
    );
    e.ok(&["py", &merge]);
    // mul and msg are called: add holds their entries
    let o = e.run("fn get add");
    assert_eq!(o.code, 0, "{o:?}");
    let row = &jsonl(&o.out)[0];
    assert_eq!(row["inside"].as_array().map(Vec::len), Some(2), "{row}");
    let fix = format!(
        "rda fn gaps -f 'NOT padding AND (address >= 0x{} AND address < 0x{})' | rda fn create -",
        add.trim_start_matches('0'),
        compute.trim_start_matches('0')
    );
    has(
        &o.err,
        &[
            "[rda] add holds 2 other functions' entries (add+0x",
            "IDA took them for its code. `rda fn rm ",
            &fix,
        ],
    );
    has(
        &e.run("dec add").err,
        &["[rda] add holds 2 other functions' entries"],
    );

    // the repair: one run of code no function holds per function, then
    // a function at each, one undo point
    e.obj("fn rm add");
    let gaps = e.rows(&[
        "fn",
        "gaps",
        "-f",
        &format!("NOT padding AND address >= 0x{add} AND address < 0x{compute}"),
    ]);
    assert_eq!(gaps.len(), 3, "{gaps:?}");
    let starts: Vec<&str> = gaps
        .iter()
        .map(|g| g["address"].as_str().unwrap())
        .collect();
    let made = e.input("fn create -", &starts.join("\n"));
    assert_eq!(made.code, 0, "{made:?}");
    assert_eq!(jsonl(&made.out).len(), 3);
    assert_eq!((size("add"), size("mul"), size("msg")), sizes);
    assert!(e.run("fn get add").err.is_empty());
    let undone = e.obj("undo")["undone"].as_str().unwrap().to_string();
    assert!(undone.starts_with("fn create "), "{undone}");
    assert_eq!(
        e.rows(&[
            "fn",
            "gaps",
            "-f",
            &format!("NOT padding AND address >= 0x{add} AND address < 0x{compute}")
        ])
        .len(),
        3
    );
    // the same from several ADDR; --end is one function's
    let mut a: Vec<String> = vec!["fn".into(), "create".into()];
    a.extend(starts.iter().map(|s| (*s).to_string()));
    assert_eq!(e.rows(a).len(), 3);
    assert_eq!((size("add"), size("mul"), size("msg")), sizes);
    e.fails(
        &format!("fn create {} {} --end {}", starts[0], starts[1], starts[2]),
        2,
        &["--end ADDR: the end of one function"],
    );
    e.fails("fn create add", 1, &["is in add already"]);

    // a pass makes them again as the database opens: `unwind`, from the
    // file's table; without one, `split`. Merged as by IDA, or a pass:
    // `unwind` leaves the ends a person gave
    let merge = format!("rda.annot.before_passes(); {merge}; rda.annot.settle()");
    e.ok(&["py", &merge]);
    assert!(!e.run("fn get add").err.is_empty());
    let opened = e.obj("open hello --recover");
    assert!(opened.get("functions_split").is_none(), "{opened}");
    assert_eq!((size("add"), size("mul"), size("msg")), sizes);
    e.ok(&["py", &merge]);
    e.ok("py \"ida_segment.set_segm_name(ida_segment.get_segm_by_name('.eh_frame'), '.other')\"");
    assert_eq!(e.obj("open hello --recover")["functions_split"], 1);
    let info = e.obj("info");
    assert_eq!(info["recovered"]["functions_split"], 1, "{info}");
    assert_eq!((size("add"), size("mul"), size("msg")), sizes);
    assert!(e.run("fn get add").err.is_empty());
}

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

#[test]
fn an_export_restores_swapped_names_and_types_in_code() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // two names swapped, one taken from a function renamed, one removed's
    for line in [
        "sym rename add tmp",
        "sym rename mul add",
        "sym rename tmp mul",
        "sym rename compute sum",
        "sym rename msg compute",
        // two functions of one name, by its overloads' parameters or not:
        // the variable's function by its address
        "lvar rename sum v2 total",
    ] {
        e.ok(line);
    }
    // data someone typed among the code: the bytes between two functions
    e.ok("type apply 004010b1 'char[15]'");
    e.ok("export --out work.rda");
    let text = e.file("work.rda");
    has(&text, &["type apply ", "'char[15]'", "lvar rename sum "]);
    let names = |e: &Env| {
        let mut n = col(&e.rows("sym ls -f 'kind = function'"), "name address");
        n.retain(|l| {
            ["add ", "mul ", "sum ", "compute "]
                .iter()
                .any(|w| l.starts_with(w))
        });
        n.sort();
        n
    };
    let other = Env::new(&["hello"]);
    other.obj("open hello");
    std::fs::write(other.work().join("work.rda"), &text).unwrap();
    other.ok("batch work.rda");
    assert_eq!(names(&other), names(&e), "{text}");
    has(&other.ok("dec sum"), &["total"]);
    has(&other.ok("export"), &["'char[15]'"]);
}

#[test]
fn passes_interrupted_leave_the_baseline_right() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("sym rename add mine");
    // passes began, changed a name, and never ended: the process went
    e.ok(&[
        "py",
        "rda.annot.before_passes(); import ida_name; \
         ida_name.set_name(rda.target.resolve('mul'), 'a_pass_said')",
    ]);
    e.ok("close");
    e.ok("sym rename compute mine_too");
    let x = e.ok("export");
    has(&x, &["mine", "mine_too"]);
    lacks(&x, &["a_pass_said"]);
    // the passes run again: what someone named before them stays theirs
    e.obj("open --recover");
    let x = e.ok("export");
    has(&x, &["mine", "mine_too"]);
    lacks(&x, &["a_pass_said"]);
    // a prototype someone said doesn't return is not taken back
    e.ok("type apply msg 'const char *__noreturn msg(void)'");
    has(&e.ok("fn get msg"), &["__noreturn"]);
    e.obj("open --recover");
    has(&e.ok("fn get msg"), &["__noreturn"]);
}

#[test]
fn a_write_during_a_long_build_starts_it_over() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("type create 'struct pair { int a; int b; };'");
    // `find c` in slices of one function; a structure changed between two
    let script = r#"
import ida_typeinf
C, H = rda.ctext, rda.hooks
class Now:
    pass
real = rda.ctx.current()
over, real.over = real.over, lambda: True
def begin(args):
    r = C.find_c(args)
    return {**args, **r["continue"]} if "continue" in r else None
args = begin({"pattern": "return"})
args = begin(args)
made = len(C._cache["lines"])
with H.writing():
    t, m = ida_typeinf.tinfo_t(), ida_typeinf.udm_t()
    t.get_named_type(None, "pair")
    t.rename_udm(0, "first")
args = begin(args)
again = len(C._cache["lines"])
real.over = over
print(made, again)
"#;
    std::fs::write(e.work().join("slices.py"), script).unwrap();
    let out = e.ok("py -F slices.py");
    assert!(out.contains("2 1"), "{out}");
    // the functions `-f 'function ~ X'` names, after a rename
    assert_eq!(e.rows("find insn call -f 'function ~ twice'").len(), 0);
    e.ok("sym rename compute twice");
    assert_eq!(e.rows("find insn call -f 'function ~ twice'").len(), 2);
}

#[test]
fn an_undo_leaves_the_decompilers_own_types() {
    // Hex-Rays adds types to the database as it decompiles, and goes on
    // using them by number: an undo of the write before takes them too,
    // and each function that needs one failed (INTERR 50098, on NEON's)
    let e = Env::new(&["shapes"]);
    e.obj("open --no-recover shapes");
    let vectors = || {
        let t = e.ok(
            r#"py "print(*(f'{n}={ida_typeinf.get_type_ordinal(None, n)}' for n in ('__m128i', '__m128d', '__m64')))""#,
        );
        t.trim().to_string()
    };
    assert_eq!(vectors(), "__m128i=0 __m128d=0 __m64=0");
    e.obj("cmt set main 'reads the shapes'");
    e.ok("find c zzzz");
    let made = vectors();
    assert!(!made.contains("=0"), "{made}");
    for step in ["undo", "undo --redo", "undo"] {
        e.obj(step);
        assert_eq!(vectors(), made, "after {step}");
    }
    // IDA's: a type made next takes another number, and an export has it alone
    e.ok("type create 'struct mine { int a; };'");
    e.ok("find c zzzz");
    assert_eq!(vectors(), made);
    let o = e.ok("export");
    has(&o, &["struct mine"]);
    assert!(!o.contains("__m"), "{o}");
}

#[test]
fn c_made_before_an_undone_write_is_made_again() {
    // an undo gives Hex-Rays back the C it kept when the write's undo point
    // was made, out of `clear_cached_cfuncs`'s reach: with other functions
    // decompiled between, the same write again never showed in it
    let e = Env::new(&["fields"]);
    e.obj("open fields");
    e.ok("type create 'struct thing { char id; };'");
    e.ok("type apply tag_of 'int tag_of(struct thing *t)'");
    let c = || e.ok("dec tag_of");
    let field = || e.ok("type field thing 0x1 tag 'unsigned char'");
    assert!(!c().contains("t->tag"));
    field();
    e.ok("dec main hi_of mode_of set_mode g_hi");
    e.obj("undo");
    field();
    has(&c(), &["t->tag"]);
    e.ok("dec main hi_of mode_of set_mode g_hi");
    e.obj("undo");
    assert!(!c().contains("t->tag"));
    e.obj("undo --redo");
    has(&c(), &["t->tag"]);
}
