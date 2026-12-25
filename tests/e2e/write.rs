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
    let aside = o.err.rsplit("is in ").next().unwrap().trim();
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
    let (before, said) = (next(), e.ok("export"));
    e.ok("patch bytes frame_dummy b8"); // five bytes, to add+0xffffffff
    assert_eq!(next(), before);
    e.ok("patch rm frame_dummy");
    assert_eq!(next(), before);
    assert_eq!(e.ok("export"), said);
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

/// A jump into the middle of another function's first instruction: IDA has
/// code there alone then, and no function.
#[test]
fn a_function_a_patch_takes_away_is_named() {
    let e = Env::new(&["shapes"]);
    e.obj("open shapes");
    let size = e.obj("fn get 0x2070")["size"].clone();
    let gone =
        "no function now, nor what was said of it: .strlen (00002070); `rda undo` brings it back";
    has(&e.run("patch bytes 0x2060 7510").err, &[gone]);
    e.ok("undo");
    assert_eq!(e.obj("fn get 0x2070")["size"], size);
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
