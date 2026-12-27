//! Two builds compared.

use super::*;

#[test]
fn diff_two_builds() {
    let e = Env::new(&["hello", "hello2"]);
    // the first database opened is the default; opening another leaves it;
    // `recorded` names the file each open wrote
    let first = e.obj("open hello2");
    assert_eq!(first["default"], true);
    has(first["recorded"].as_str().unwrap(), &["/work/.rda.toml"]);
    let o = e.run("open hello -o json");
    has(
        &o.err,
        &["the default database stays hello2: -d hello picks this one"],
    );
    let r: Json = serde_json::from_str(&o.out).unwrap();
    assert!(
        r.get("default").is_none() && r["recorded"].is_string(),
        "{o:?}"
    );
    e.ok("use hello");
    has(&e.file(".rda.toml"), &["default = \"hello\""]);
    // opened again: nothing new to record
    assert!(e.obj("open hello").get("recorded").is_none());
    // an .i64 opened by path stays out of the workspace: its path names it
    e.ok("-d hello2 save");
    let idb = e.obj("-d hello2 info")["database"]
        .as_str()
        .unwrap()
        .to_string();
    std::fs::copy(&idb, e.work().join("mine.i64")).unwrap();
    let toml = e.file(".rda.toml");
    let o = e.run("open mine.i64 -o json");
    assert!(o.code == 0, "{o:?}");
    has(
        &o.err,
        &["-d mine.i64 picks this one for a command (--name NAME gives it an alias)"],
    );
    assert_eq!(e.file(".rda.toml"), toml);
    assert_eq!(e.obj("-d mine.i64 fn get main")["address"], "004011a4"); // hello2's
    // status lists it by that path, as a process rda started
    assert!(
        col(&e.rows("status"), "database").contains(&"mine.i64".to_string()),
        "{:?}",
        e.rows("status")
    );
    e.ok("-d mine.i64 close");
    // a binary for one task: its database made on first use, named by its
    // path, and .rda.toml left as it was (a tracked file), by -d and by
    // `open --no-alias`
    std::fs::create_dir_all(e.work().join("one")).unwrap();
    std::fs::copy(e.work().join("hello"), e.work().join("one/hello3")).unwrap();
    assert_eq!(e.obj("-d one/hello3 fn get main")["address"], "004011a1"); // hello's
    let o = e.run("open one/hello3 --no-alias -o json");
    let r: Json = serde_json::from_str(&o.out).unwrap();
    assert!(
        r["database"] == "one/hello3" && r.get("recorded").is_none(),
        "{o:?}"
    );
    has(
        &o.err,
        &["the default database stays hello: -d one/hello3 picks this one for a command\n"],
    );
    assert!(!o.err.contains("--name"), "{o:?}");
    // one with an alias already: that names it
    assert_eq!(e.obj("open hello2 --no-alias")["database"], "hello2");
    assert_eq!(e.file(".rda.toml"), toml);
    assert_eq!(col(&e.rows("ls"), "database"), ["hello", "hello2"]);
    e.fails("open hello --no-alias --name h", 2, &["--no-alias"]);
    e.ok("-d one/hello3 close");
    has(&e.ok("rm one/hello3"), &["removed one/hello3"]);
    assert_eq!(e.file(".rda.toml"), toml);
    // a .rda.toml git tracks stays as it is: open, use and rm record in
    // .rda.local.toml, read on top of it
    let git = |args: &[&str]| {
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(e.work())
            .args(args)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git {args:?}");
    };
    let ws = e.work().join(".rda.toml");
    std::fs::write(&ws, toml.clone() + "gone = \"nothere\"\n").unwrap();
    let shared = e.file(".rda.toml");
    git(&["init", "-q"]);
    git(&["add", ".rda.toml"]);
    let o = e.run("open one/hello3 --name h3 -o json");
    let r: Json = serde_json::from_str(&o.out).unwrap();
    has(r["recorded"].as_str().unwrap(), &["/work/.rda.local.toml"]);
    has(
        &o.err,
        &[
            ".rda.local.toml records this workspace's aliases from now on, as git tracks .rda.toml (it stays as it is): add .rda.local.toml to .gitignore",
        ],
    );
    assert_eq!(e.file(".rda.toml"), shared);
    assert_eq!(
        col(&e.rows("ls"), "database"),
        ["gone", "hello", "hello2", "h3"]
    );
    e.ok("use h3");
    has(
        &e.file(".rda.local.toml"),
        &["default = \"h3\"", "h3 = \"one/hello3\""],
    );
    assert_eq!(
        e.obj("info")["database"].as_str().unwrap(),
        e.obj("-d h3 info")["database"].as_str().unwrap()
    );
    // an alias the shared file has is not copied; the note is once
    let o = e.run("use hello");
    assert!(o.code == 0 && !o.err.contains(".gitignore"), "{o:?}");
    has(&e.file(".rda.local.toml"), &["default = \"hello\""]);
    assert!(!e.file(".rda.local.toml").contains("hello2"));
    e.ok("-d h3 close");
    has(&e.ok("rm h3"), &["removed h3"]);
    assert!(!e.file(".rda.local.toml").contains("h3"));
    assert_eq!(e.file(".rda.toml"), shared);
    // an alias only the shared file has stays there
    has(
        &e.ok("rm gone"),
        &[
            "gone has no database; .rda.toml keeps its alias (rda records aliases in .rda.local.toml)",
        ],
    );
    assert_eq!(e.file(".rda.toml"), shared);
    std::fs::remove_dir_all(e.work().join(".git")).unwrap();
    std::fs::write(&ws, &toml).unwrap();
    std::fs::remove_file(e.work().join(".rda.local.toml")).unwrap();
    // with two databases, an empty answer or a miss names the one asked
    has(
        &e.run("fn ls no_such_fn").err,
        &["no rows in hello, the workspace default"],
    );
    e.fails(
        "fn get no_such_fn",
        1,
        &["tip: in hello, the workspace default (-d picks another database)"],
    );

    // every function matched, the changed ones first
    let all = e.rows("diff prog --vs hello2 --limit 0");
    assert_eq!(all[0]["name"], "compute", "{all:?}");
    assert_eq!(
        col(&e.rows("diff prog --vs hello2 -f 'similarity < 1'"), "name"),
        ["compute", "main"]
    );
    assert_eq!(
        col(&e.rows("diff prog --vs hello2 -f changed"), "name"),
        ["compute", "main"]
    );
    // the same functions and imports, every match named; an import on both
    // sides has no code to compare: left out
    assert!(
        all.iter()
            .all(|r| r.get("only").is_none() && r["name"] != r["address"] && r["name"] != "printf"),
        "{all:?}"
    );
    let main = all.iter().find(|r| r["name"] == "main").unwrap();
    assert_eq!(pick(main, "other step"), "main symbol");
    let count = e.run("diff prog --vs hello2 --count");
    has(
        &count.err,
        &["matched (2 changed), 0 only here, 0 only in hello2"],
    );
    // a list over the whole database stops at the cap, filtered and sorted
    // too, and says so; a count sees every row
    e.ok("cfg set limit 5");
    for argv in ["diff prog --vs hello2", "fn ls -f 'size > 0' --sort -size"] {
        let o = e.run(argv);
        assert!(
            o.out.lines().count() == 5 && o.err.contains("--limit 0 for all"),
            "{argv}: {o:?}"
        );
    }
    assert!(
        e.ok("fn ls -f 'size > 0' --count")
            .trim()
            .parse::<usize>()
            .unwrap()
            > 5
    );
    e.ok("cfg unset limit");

    // where addresses are in the other build: a function's match, an
    // instruction's (its match, or the nearest before one that has
    // none), a symbol, what matched code refers to; one row each, in order
    let o = e.input(
        "diff addr - --vs hello2",
        "0x4011A1\nmain+0x10\ncompute+0x2f\n__data_start\nno_such\n",
    );
    assert!(o.code == 0, "{o:?}");
    assert_eq!(
        col(
            &jsonl(&o.out),
            "input address other_address other how changed"
        ),
        [
            "- 004011a1 004011a4 main match true",
            "main+0x10 004011b1 004011b4 main+0x10 insn true",
            "compute+0x2f 00401199 0040119c compute+0x32 insn true",
            "__data_start 00404008 00404008 __data_start name -",
            "no_such - - - - -"
        ],
        "{o:?}"
    );
    has(&o.err, &["1 of 5 not found in hello2"]);
    assert_eq!(e.ok("cfg"), e.ok("cfg ls"));

    // the C, unified
    has(
        &e.ok("diff fn compute --vs hello2"),
        &[
            "--- compute (hello)\n+++ compute (hello2)",
            "-  return (unsigned int)mul(v2, 2);\n+  return (unsigned int)mul(v2, 3) + 1;",
        ],
    );
    let d = e.ok("diff fn main --vs hello2 -U 0");
    let changed: Vec<&str> = d
        .lines()
        .filter(|l| l.starts_with(['-', '+']) && !l.starts_with("---") && !l.starts_with("+++"))
        .collect();
    assert!(
        changed.len() == 2 && changed[0].ends_with(" & 1;") && changed[1].ends_with(" & 3;"),
        "no context: {d}"
    );
    has(&e.ok("diff fn compute add"), &["+++ add"]);
    has(&e.ok("diff fn add --vs hello2"), &["no difference"]);
    e.fails("diff fn nope_fn --vs hello2", 1, &["nope_fn"]);
    let st = e.obj("diff fn compute --vs hello2 --stat");
    assert!(
        pick(&st, "added removed") == "1 1" && st["similarity"].as_f64() > Some(0.8),
        "{st}"
    );
    // a call tree: the functions whose C differs, the rest counted (msg,
    // add, mul and the PLT stub .printf; the import it jumps to has no C
    // either side)
    let t = e.run("diff fn main --vs hello2 --depth 2 -o json");
    let rows: Vec<Json> = serde_json::from_str(&t.out).unwrap();
    assert_eq!(
        col(&rows, "name depth status added removed"),
        ["main 0 changed 1 1", "compute 1 changed 1 1"]
    );
    has(&t.err, &["4 functions of the tree the same"]);
    e.fails("diff fn main --vs hello2 --depth 1 --stat", 2, &["--stat"]);

    // what was learned here, for the other build: each address moved
    // through the matches (main's entry, .term_proc's code the same at
    // another address); inside a function whose code changed, left out
    e.ok("sym rename mul times");
    e.ok("lvar rename times a2 rhs"); // an argument: the prototype names it
    e.ok("cmt set main 'the entry' --kind func");
    e.ok("cmt set main+4 'in main'");
    e.ok("cmt set .term_proc+4 'in term'");
    e.ok("lvar rename compute v2 total");
    e.ok("tag add main todo");
    has(
        &e.ok("export --for hello2 --out port.rda"),
        &[
            "wrote port.rda: 1 prototype, 1 name, 2 comments, 1 tag; left out: 1 comment, 1 variable (not in a function matched, or in one whose code changed)",
        ],
    );
    let f = e.file("port.rda");
    has(
        &f,
        &[
            "# rda export of hello2 (sha256 ",
            "# from hello, moved through diff prog's ",
            "# restore: rda -d hello2 batch FILE --keep-going",
            "type apply 0040114a '__int64 __fastcall(int a1, int rhs)'\nsym rename 0040114a times\n",
            "cmt set 004011ec 'in term' --kind line\ncmt set 004011a4 'the entry' --kind func\ntag add 004011a4 todo\n",
        ],
    );
    assert!(!f.contains("in main") && !f.contains("total"), "{f}");
    e.ok("-d hello2 batch port.rda --keep-going");
    assert_eq!(
        col(&e.rows("-d hello2 cmt ls"), "address loc text"),
        ["004011a4 main the entry", "004011ec .term_proc+0x4 in term"]
    );
    has(&e.ok("-d hello2 dec times"), &["times(int a1, int rhs)"]);
    assert_eq!(col(&e.rows("-d hello2 tag ls"), "loc"), ["main"]);
    e.fails("export --for hello", 2, &["OTHER is this database"]);

    // pointers, by what they point to; bytes
    let p = e.rows("diff data __frame_dummy_init_array_entry 8 --vs-addr __do_global_dtors_aux_fini_array_entry --as ptr");
    assert_eq!(
        pick(&p[0], "target other_target"),
        "frame_dummy __do_global_dtors_aux"
    );
    let same = e.ok("diff data __frame_dummy_init_array_entry 8 --vs hello2 --as ptr");
    has(&same, &["point to the same things"]);
    let b = e.rows("diff data main 32 --vs hello2");
    assert!(
        !b.is_empty() && b.iter().all(|r| r["bytes"] != r["other_bytes"]),
        "{b:?}"
    );

    // a database's alias where a target goes: -d meant (after the diffs: a decompile
    // saves a prototype Hex-Rays guessed)
    e.fails(
        "dis hello -n 2",
        1,
        &["tip: hello is a database here: rda -d hello dis -n 2"],
    );
    has(
        &e.ok("dec hello main"),
        &[
            "// hello: error: no address or name matches it; hello is a database here: rda -d hello dec main",
        ],
    );

    // the store: sizes and saves; a database rda made, deleted
    let ls = e.rows("ls --all");
    assert!(
        ls.len() == 2
            && ls
                .iter()
                .all(|r| r["size"].as_u64() > Some(1000) && r.get("saved").is_some()),
        "{ls:?}"
    );
    e.fails("rm hello2", 2, &["close` first"]);
    e.ok("-d hello2 close");
    // a second alias of one database goes alone, open or not, and the
    // default moves to the one left
    e.ok("open hello2 --name again");
    e.ok("use again");
    has(
        &e.ok("rm again"),
        &["forgot again; its database stays, as hello2 names it too, now the default"],
    );
    let toml = e.file(".rda.toml");
    assert!(
        !toml.contains("again") && toml.contains("default = \"hello2\""),
        "{toml}"
    );
    e.ok("use hello");
    e.ok("-d hello2 close");
    // the export's work replayed there is its own
    e.fails(
        "rm hello2",
        2,
        &["hello2 holds work (1 prototype, 1 name, 2 comments, 1 tag)"],
    );
    has(&e.ok("rm hello2 --force"), &["removed hello2"]);
    assert!(!e.file(".rda.toml").contains("hello2"));
    assert_eq!(e.rows("ls --all").len(), 1);
}

#[test]
fn export_moves_virtual_methods() {
    // a stripped firmware's next build adds a method before submit and
    // rewrites it; the slots' discriminators (the vtables' authenticated
    // pointers, as the files have them) match submit to submit
    let e = Env::new(&["ring", "ring2"]);
    e.obj("open ring");
    e.obj("open ring2");
    e.ok("sym rename sub_4 Ring::submit");
    e.ok("cmt set Ring::submit 'queues one' --kind func");
    e.ok("sym rename sub_14 Ring::reset");
    has(
        &e.ok("export --for ring2 --out port.rda"),
        &["wrote port.rda: 2 names, 1 comment"],
    );
    let f = e.file("port.rda");
    has(
        &f,
        &[
            "(2 by the slot of a vtable)",
            "sym rename 0000000c Ring::submit\n",
            "sym rename 00000040 Ring::reset\n",
            "cmt set 0000000c 'queues one' --kind func\n",
        ],
    );
    assert!(!f.contains("00000004"), "{f}");
}

/// The matches rda keeps of pairs of databases: each one's record, and the
/// file it names, which each run that matches again writes anew.
fn kept(e: &Env) -> Vec<String> {
    let dir = e.dir.path().join("cache/rda/diff");
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .map(|d| std::fs::read_to_string(d.unwrap().path().join("meta.json")).unwrap())
        .collect();
    out.sort();
    out
}

#[test]
fn diff_again_after_a_change() {
    let e = Env::new(&["hello", "hello2"]);
    e.obj("open hello");
    e.obj("open hello2");
    e.ok("diff prog --vs hello2");
    let first = kept(&e);
    assert_eq!(first.len(), 1, "{first:?}");
    // the same pair again: what the last run found
    e.ok("diff prog --vs hello2");
    e.ok("diff addr main --vs hello2");
    assert_eq!(kept(&e), first);
    // after a rename, found again
    e.ok("-d hello2 sym rename mul product");
    let o = e.run("diff prog --vs hello2 -f 'name = mul'");
    assert_eq!(
        col(&jsonl(&o.out), "name other renamed"),
        ["mul product true"]
    );
    assert_ne!(kept(&e), first);
    e.ok("-d hello2 undo");
    // one made while the code was read: its result is not kept as after it
    let renames = "b = rda.builds\nwas = b._Reading.document\ndef once(self):\n    b._Reading.document = was\n    d = was(self)\n    ida_name.set_name(0x40114a, 'product')\n    return d\nb._Reading.document = once";
    e.ok(&["-d", "hello2", "py", renames]);
    let before = kept(&e);
    e.ok("diff prog --vs hello2");
    assert_eq!(kept(&e), before);
    let o = e.run("diff prog --vs hello2 -f 'name = mul'");
    assert_eq!(col(&jsonl(&o.out), "name other"), ["mul product"]);
    assert_ne!(kept(&e), before);
}

#[test]
fn a_change_in_numbers_alone() {
    // hello with another constant in main (`mov $0x15,%esi`), as a source
    // line's number is in a panic
    let e = Env::new(&["hello"]);
    let mut d = std::fs::read(e.work().join("hello")).unwrap();
    assert_eq!(d[0x11a9..0x11ab], [0xbe, 0x15]);
    d[0x11aa] = 0x17;
    std::fs::write(e.work().join("next"), d).unwrap();
    e.obj("open hello");
    e.obj("open next");
    // a number IDA shows as an offset in one build alone is still a number:
    // compute's `mov $2,%esi`
    let n = e.ok("py 'import ida_offset; ida_offset.op_plain_offset(0x40118d, 1, 0); any(ida_bytes.is_off(ida_bytes.get_flags(0x40118d), i) for i in range(2))'");
    assert_eq!(n.trim(), "true");
    let o = e.run("diff prog --vs next -f changed");
    assert_eq!(col(&jsonl(&o.out), "name numbers"), ["main true"], "{o:?}");
    has(
        &o.err,
        &["(1 changed, 1 of them in numbers alone: -f 'changed AND NOT numbers')"],
    );
    assert!(
        e.rows("diff prog --vs next -f 'changed AND NOT numbers'")
            .is_empty()
    );
    assert_eq!(
        col(
            &e.rows("diff addr main compute --vs next"),
            "address changed numbers"
        ),
        ["004011a1 true true", "0040116a - -"]
    );
    // the number IDA adds to a name another function has is no symbol's
    let names = e.ok("py 'ida_name.set_name(0x401136, \"mul_0\"); r = rda.builds._Reading([]); r.step(lambda: False); [n for f in r.out for n in f.get(\"symbols\", []) if n.startswith(\"mul\")]'");
    assert_eq!(names.matches("mul").count(), 2, "{names}");
    assert!(!names.contains("mul_0"), "{names}");
}

/// One instruction edited in each function, in a build where every address
/// is another: its condition, its width, its index, a small constant (of a
/// file at address 0, where each could be an address) or one from a pool
/// beside the code. The functions left alone are the same.
#[test]
fn one_instruction_edited() {
    let builds = |of: &str, end: &str| [format!("edits_{of}.{end}"), format!("edits_{of}_2.{end}")];
    for (of, end) in [
        ("x64", "so"),
        ("aarch64", "o"),
        ("thumb", "o"),
        ("i386", "o"),
    ] {
        let [one, two] = builds(of, end);
        let e = Env::new(&[&one, &two]);
        e.obj(&format!("open {one}"));
        e.obj(&format!("open {two}"));
        let rows = e.rows(&format!("-d {one} diff prog --vs {two}"));
        let named = |start: &str| -> Vec<&Json> {
            let of = |r: &&Json| r["name"].as_str().is_some_and(|n| n.starts_with(start));
            rows.iter().filter(of).collect()
        };
        let (same, edited) = (named("same_"), named("c_"));
        assert_eq!((same.len(), edited.len()), (6, 15), "{of}: {rows:?}");
        for r in same {
            assert!(r.get("changed").is_none(), "{of}: {r}");
        }
        for r in edited {
            let name = r["name"].as_str().unwrap();
            assert_eq!(r["changed"], true, "{of}: {r}");
            let moved = ["c_ret", "c_big", "c_store", "c_global"].contains(&name);
            assert_eq!(r["numbers"] == true, moved, "{of}: {r}");
        }
        if of == "x64" {
            // the same code, a jump in it longer there: what follows moved on
            e.ok(&format!("-d {one} cmt set same_jump+0xc 'if not'"));
            let out = e.ok(&format!("-d {one} export --for {two}"));
            has(&out, &["cmt set 000010cf 'if not' --kind line"]);
        }
    }
}

#[test]
fn two_kernelcaches_compared_by_image() {
    // from the files alone: no database, no IDA process
    let e = Env::new(&["kc_old", "kc_new", "hello"]);
    let o = e.run("-d kc_old diff images --vs kc_new");
    assert_eq!(
        col(
            &jsonl(&o.out),
            "image changed numbers only_here only_there functions only"
        ),
        [
            "com.test.bare 6 0 1 1 7 -",
            "com.test.one 3 2 1 1 11 -",
            "com.test.old - - - - 1 this",
            "com.test.new - - - - 1 other"
        ]
    );
    has(
        &o.err,
        &["4 images in both: 2 differ, 2 have the same code"],
    );
    // one's functions, by the last part of its name: one side's, then the
    // least alike, those with another number last
    let o = e.run("-d kc_old diff images one --vs kc_new");
    assert_eq!(
        col(&jsonl(&o.out), "name other only changed numbers"),
        [
            "_gone - this - -",
            "- Foo::added other - -",
            "_field - - code -",
            "Foo::bar - - code -",
            "_callee - - calls -",
            "_line - - numbers 100 -> 103",
            "_f.cold.2 - - numbers 22 -> 24"
        ],
        "{o:?}"
    );
    has(
        &o.err,
        &["com.test.one: 5 functions the same, 5 changed, 1 only here, 1 only in kc_new"],
    );
    assert_eq!(
        col(
            &e.rows("-d kc_old diff images one --vs kc_new -f 'changed AND NOT numbers'"),
            "name"
        ),
        ["_field", "Foo::bar", "_callee"]
    );
    assert!(e.rows("-d kc_old diff images two --vs kc_new").is_empty());
    // functions without symbols, changed and in another order: matched by
    // what they say, call and are, and how sure that is
    let rows = e.rows("-d kc_old diff images bare --vs kc_new -f 'confidence >= 0.5'");
    assert_eq!(rows.len(), 6, "{rows:?}");
    for r in &rows {
        assert!(r["name"].as_str().unwrap().starts_with("sub_"), "{r}");
        assert_ne!(r["name"], r["other"], "{r}");
    }
    // an alias's file, and the kernelcache beside a database of one
    std::fs::write(
        e.work().join(".rda.toml"),
        "[db]\ndefault = \"old\"\nold = \"kc_old\"\n",
    )
    .unwrap();
    std::fs::write(e.work().join("kc_new.com.test.one.i64"), "").unwrap();
    for other in ["kc_new", "kc_new.com.test.one.i64"] {
        let rows = e.rows(&format!("diff images --vs {other} -f changed"));
        assert_eq!(col(&rows, "image"), ["com.test.bare", "com.test.one"]);
    }
    assert!(e.rows("status").is_empty());
    e.fails("diff images --vs old", 2, &["OTHER is this kernelcache"]);
    e.fails("diff images --vs hello", 2, &["hello is not a kernelcache"]);
    e.fails(
        "diff images nope --vs kc_new",
        2,
        &["no kext \"nope\" (6 kexts"],
    );
    e.fails(
        "diff images test --vs kc_new",
        2,
        &["5 kexts match \"test\""],
    );
}

#[test]
fn two_caches_matched_by_image() {
    // a cache's segments are named by image: the program's own code is
    // com.x's here, the rest (its stubs, .init) com.y's
    let e = Env::new(&["hello", "hello2"]);
    for f in ["hello", "hello2"] {
        e.obj(&format!("open {f} --name {f}"));
        let n = e.ok(&format!(
            "-d {f} py \"[ida_segment.set_segm_name(ida_segment.getnseg(i), ('com.x:' if n == '.text' else 'com.y:') + n) for i in range(ida_segment.get_segm_qty()) for n in [ida_segment.get_segm_name(ida_segment.getnseg(i))]] and 1\""
        ));
        assert_eq!(n.trim(), "1");
    }
    let every = e.rows("diff prog --vs hello2");
    let of = |image: &str, rows: &[Json]| {
        let mut v: Vec<String> = rows
            .iter()
            .filter(|r| r["image"] == image)
            .map(|r| pick(r, "address other_address"))
            .collect();
        v.sort();
        v
    };
    assert!(of("com.x", &every).len() > 5 && of("com.y", &every).len() > 1);
    // -f names one: its functions alone are matched, as in the whole run
    let o = e.run("diff prog --vs hello2 -f 'image = com.x' --fields address,other_address,image");
    has(&o.err, &["matched the functions of com.x alone"]);
    assert_eq!(of("com.x", &jsonl(&o.out)), of("com.x", &every));
    assert!(of("com.y", &jsonl(&o.out)).is_empty());
    // an import both have is in both, matched or not
    let o = e.run("diff prog --vs hello2 -f 'image = com.y'");
    let of_y = jsonl(&o.out);
    let side = |key: &str, only: &str| {
        let rows = of_y.iter().filter(|r| r["only"] == only);
        let of = rows.filter(|r| r["import"] == true).map(|r| r[key].clone());
        of.collect::<Vec<_>>()
    };
    let (this, other) = (side("name", "this"), side("other", "other"));
    assert!(this.iter().all(|n| !other.contains(n)), "{of_y:?}");
    let o = e.run("diff prog --vs hello2 -f 'image = com.z'");
    assert_eq!(o.code, 2);
    has(&o.err, &["has no function of com.z"]);
    // unasked, of the images a database was opened for; each result kept
    let idb = e.obj("info")["database"].as_str().unwrap().to_string();
    std::fs::write(format!("{idb}.images"), "com.x\n").unwrap();
    let before = kept(&e);
    let o = e.run("diff prog --vs hello2");
    has(&o.err, &["matched the functions of com.x alone"]);
    assert!(jsonl(&o.out).iter().all(|r| r.get("image").is_none()));
    let o = e.run("diff prog --vs hello2 -f \"image ~ ''\"");
    assert!(!o.err.contains("alone"), "{o:?}");
    assert_eq!(jsonl(&o.out).len(), every.len());
    assert_eq!(kept(&e), before);
    // an address in the image is found by its run, another by the whole one
    assert_eq!(
        col(&e.rows("diff addr main --vs hello2"), "other_address"),
        ["004011a4"]
    );
    let plt = e.rows("fn ls -f 'image = com.y'")[0]["address"]
        .as_str()
        .unwrap()
        .to_string();
    let o = e.run(&["diff", "addr", &plt, "--vs", "hello2"]);
    has(&o.out, &["\"other_address\""]);
    // beside a single binary's (a kext out of the cache), all of that one's
    std::fs::copy(e.work().join("hello2"), e.work().join("alone")).unwrap();
    e.obj("open alone --name alone --fresh");
    let addr = "diff addr main --vs alone";
    for cmd in [
        "diff prog --vs alone",
        addr,
        "-d alone diff prog --vs hello",
    ] {
        assert!(!e.rows(cmd).is_empty(), "{cmd}");
    }
    assert_eq!(col(&e.rows(addr), "other_address"), ["004011a4"]);
    // the filter names the cache's image: what matches in it, and what only
    // the binary has, from either side; an import of another image of the
    // cache's isn't the binary's alone
    let matched = |rows: &[Json]| rows.iter().filter(|r| r.get("only").is_none()).count();
    for image in ["image = com.x", "image ~ ''"] {
        let ours = e.rows(&["diff", "prog", "--vs", "alone", "-f", image]);
        let theirs = e.rows(&["-d", "alone", "diff", "prog", "--vs", "hello", "-f", image]);
        assert!(matched(&ours) > 3, "{image}: {ours:?}");
        assert_eq!(matched(&ours), matched(&theirs), "{image}");
        assert_eq!(ours.len(), theirs.len(), "{image}: {ours:?} {theirs:?}");
        let imports = theirs.iter().filter(|r| r.get("import").is_some());
        assert_eq!(imports.count(), 0, "{image}: {theirs:?}");
    }
    let only = e.rows("-d alone diff prog --vs hello -f 'image = com.x AND only = this'");
    assert!(!only.is_empty() && only.iter().all(|r| r.get("image").is_none()));
}
