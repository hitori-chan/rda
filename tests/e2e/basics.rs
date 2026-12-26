//! The read commands on a small ELF, list options, formats, errors, and a database's life.

use super::*;

#[test]
fn elf_lists_and_code() {
    let e = Env::new(&["hello"]);

    // open: a database in rda's store, the workspace default
    let o = e.obj("open hello");
    assert_eq!(o["database"], "hello");
    has(o["idb"].as_str().unwrap(), &["/data/rda/db/hello-"]);
    assert!(o["functions"].as_u64() >= Some(10), "{o}");
    has(&e.file(".rda.toml"), &["default = \"hello\""]);
    assert!(
        !e.work().join("hello.i64").exists(),
        "rda wrote next to the input"
    );

    // info, functions
    assert_eq!(
        pick(&e.obj("info"), "processor analysis"),
        "metapc complete"
    );
    let f = e.rows("fn ls");
    let n = col(&f, "name");
    for want in ["main", "add", "mul", "msg", "compute"] {
        assert!(n.iter().any(|x| x == want), "{want}: {n:?}");
    }
    // --count counts every row, past the default cap too
    assert_eq!(e.ok("fn ls --count").trim(), f.len().to_string());
    let counted = e.run_with("fn ls --count", ("RDA_LIMIT", "5"));
    assert_eq!(counted.out.trim(), f.len().to_string());
    // a PATTERN written as a regular expression is one, any case; one
    // that matches nothing says how to look for the text
    assert_eq!(
        col(&e.rows("fn ls '^(MAIN|compute)$'"), "name"),
        ["compute", "main"]
    );
    has(
        &e.run("fn ls 'nomain|nocompute'").err,
        &[
            "no name matches the regular expression \"nomain|nocompute\" (any case); the text itself: -f \"name ~ 'nomain|nocompute'\"",
        ],
    );
    e.fails(
        "fn ls 'main|'",
        2,
        &["an empty alternative matches every name"],
    );
    // `$` is the end of the text, not the line's: "%s: %d\n" has more
    assert_eq!(e.ok("str ls '%d$' --count").trim(), "0");
    assert_eq!(e.ok("str ls '%d\\s$' --count").trim(), "1");
    // so does a `~` in a filter
    has(
        &e.run("fn ls -f \"name ~ 'ma(in|ain)' AND size > 1\"").err,
        &[
            "no name contains \"ma(in|ain)\": `~` is text; a regular expression is -f \"name =~ 'ma(in|ain)'\"",
        ],
    );
    // a name's `*` is any text; -f twice ANDs
    assert_eq!(col(&e.rows("fn ls 'c*mp*e'"), "name"), ["compute"]);
    assert_eq!(
        col(&e.rows("fn ls -f 'name ~ mu' -f 'name ~ l'"), "name"),
        ["mul"]
    );
    // a sort by a field no row has says so, and keeps the order; one some
    // rows have doesn't
    let by = e.run("fn ls --sort -sise");
    has(&by.err, &["--sort: no row has sise (fields here: "]);
    assert_eq!(by.out, e.ok("fn ls"));
    let by = e.run("fn ls --sort -size,address").err;
    assert!(!by.contains("--sort"), "{by}");
    let only = e.rows("fn ls -f 'name = compute' --fields name,size");
    assert!(
        only.len() == 1 && only[0]["size"].as_u64() > Some(10),
        "{only:?}"
    );
    let some = e.obj("fn get main --fields address,size");
    assert_eq!(
        some.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["address", "size"]
    );
    e.fails(
        "fn get main --fields nope",
        2,
        &["fields here: name, address"],
    );
    // its end is the last address, as --end takes it: the same instructions
    let main = e.obj("fn get main");
    assert_eq!(
        pick(&main, "address calls end refs_to"),
        "004011a1 3 004011e3 2"
    );
    has(main["signature"].as_str().unwrap(), &["main("]);
    let end = main["end"].as_str().unwrap();
    assert_eq!(
        e.ok(&["dis", "004011a1", "--end", end, "--count"]),
        e.ok("dis main --count")
    );

    // code: dis prints assembly, piped too, whatever the rows' format
    let d = e.ok("dis main");
    assert!(d.starts_with("main:\n004011a1  55"), "{d}");
    // a function's entry is the function, as its name: all of it
    assert_eq!(e.ok("dis 004011a1"), d);
    assert_eq!(e.ok("xref from 004011a1"), e.ok("xref from main"));
    assert!(e.rows("xref from main").len() > 1);
    assert_eq!(e.run_with("dis main", ("RDA_FORMAT", "tsv")).out, d);
    has(&d, &["call    compute", "sub     rsp, 0x10"]);
    let ctx: Vec<String> = e.ok("dis main+4 -C 1").lines().map(String::from).collect();
    assert!(
        ctx.len() == 3 && ctx[1].starts_with("> 004011a5"),
        "{ctx:?}"
    );
    // a function by name: -C is around all of it, -n its first instructions
    let insns = |t: &str| t.lines().filter(|l| !l.ends_with(':')).count();
    let around = e.ok("dis main -C 2");
    assert!(
        around.contains(&d) && !around.starts_with("main:"),
        "{around}"
    );
    assert_eq!(insns(&around), insns(&d) + 4, "{around}");
    assert_eq!(insns(&e.ok("dis main -n 3")), 3);
    // the C: hex constants, no argument hints
    has(
        &e.ok("dec msg main"),
        &["return \"an-e2e-marker-string\";", "compute(0x15, 0x15"],
    );
    // analysis queued after the database's first (by py here, by Hex-Rays
    // as it decompiles): nothing runs it in a process without a GUI, so the
    // next command does, before it answers
    e.ok("py 'import ida_auto, ida_ida; ida_auto.plan_range(ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()); 1'");
    let w = e.run("dec main");
    assert!(
        w.code == 0 && w.out.contains("compute(") && w.err.is_empty(),
        "{w:?}"
    );
    assert_eq!(
        e.ok("py 'import ida_auto; ida_auto.auto_is_ok()'").trim(),
        "true"
    );
    // the functions a list names, on stdin (a line's first word): a file each
    let at = e.obj("fn get compute")["address"]
        .as_str()
        .unwrap()
        .to_string();
    let d = e.input("dec - --out c/", &format!("main\n{at}  compute  (43)\n"));
    assert!(d.code == 0 && d.out.contains("2 functions"), "{d:?}");
    for f in ["main.c", "compute.c"] {
        assert!(e.work().join("c").join(f).is_file(), "{f}");
    }
    // one with no C among them: the rest are written, and why is said
    let d = e.input("dec - --out some/", "main\nnosuch\nadd\n");
    assert!(d.code == 0 && d.out.contains("2 functions"), "{d:?}");
    has(&d.out, &["; 1 failed"]);
    has(&d.err, &["nosuch: no address or name matches"]);
    assert_eq!(std::fs::read_dir(e.work().join("some")).unwrap().count(), 2);
    e.fails("dec nosuch --out none/", 1, &["nosuch: "]);
    assert!(!e.work().join("none").exists());
    // a call of many gives what it has once its slice's time is up, and
    // how many are left; `rda status` says which it is at
    e.ok(&[
        "py",
        "c = rda.ctx.current(); real, c.over = c.over, lambda: True; seen = []; \
         W = rda.worker; doing, W.doing = W.doing, seen.append; \
         r = rda.decomp.dec({'targets': ['main', 'add', 'mul'], 'nth': [5, 9]}); \
         W.doing = doing; c.over = real; \
         assert (len(r['rows']), r['rest']) == (1, 2), r; \
         assert seen[0].endswith(', 5 of 9'), seen",
    ]);
    // each line its statement's address
    has(
        &e.ok("dec main --addr --grep compute"),
        &["  004011b8    v5 = compute(0x15"],
    );
    // the whole C plain; a window of it (--lines, --grep, --at) numbered
    let full = e.ok("dec main");
    let head = "int __fastcall main(int argc";
    assert!(full.lines().any(|l| l.starts_with(head)), "{full}");
    has(&e.ok("dec main --lines 1:"), &[&format!("\n    1  {head}")]);
    let g = e.ok(r"dec main --grep 'compute\('");
    assert!(
        g.lines()
            .any(|l| l.trim_start().starts_with(char::is_numeric) && l.contains("compute(")),
        "{g}"
    );
    let at = e.ok("dec --at 004011b3 -C 1");
    assert!(
        at.lines()
            .any(|l| l.starts_with('>') && l.contains("compute(")),
        "{at}"
    );
    // C is no list; -C is for --grep and --at
    e.fails("dec main --limit 2", 2, &["--lines A:B", "rda fn mem"]);
    e.fails("dec main --refs", 2, &["rda fn mem FUNC"]);
    e.fails("dec main --lines 2:4 -C 2", 2, &["--grep"]);
    // --no-locals: the C without the local variables' declarations
    let ls: Vec<&str> = full.lines().collect();
    let blank = ls.iter().position(|l| l.is_empty()).unwrap();
    assert!(blank > 3, "main declares locals: {full}");
    let want: Vec<&str> = ls[..3].iter().chain(&ls[blank + 1..]).copied().collect();
    assert_eq!(
        e.ok("dec main --no-locals").lines().collect::<Vec<_>>(),
        want
    );
    // the locals one line per type, without Hex-Rays' registers and stack
    // slots; --raw prints them as Hex-Rays does
    has(&full, &["  const char *v3;\n  int v5;\n\n"]);
    has(
        &e.ok("dec main --raw"),
        &["  const char *v3; // rax\n  int v5; // [rsp+Ch] [rbp-4h]\n"],
    );
    // the whole C, however long; a window says how many lines there are
    // (the `// main @ …` header is no line of the C)
    assert!(e.obj("dec main")[0].get("lines").is_none());
    assert_eq!(e.obj("dec main --lines 2:3")[0]["lines"], ls.len() - 1);

    // addresses and references
    let r = e.rows("addr main+4 0x402004");
    assert_eq!(
        pick(&r[0], "loc function_offset segment"),
        "main+0x4 0x4 .text"
    );
    assert_eq!(pick(&r[1], "data value"), "string an-e2e-marker-string");
    let x = e.rows("xref to compute");
    assert_eq!(loc_fns(&x), ["main"]);
    assert!(x[0].get("function").is_none(), "loc names it: {x:?}");
    let x = e.rows("xref to compute --fields function,kind -f 'function ~ mai'");
    assert_eq!(col(&x, "function kind"), ["main call"]);
    let callees = col(&e.rows("cg callees main"), "name");
    assert!(
        callees.contains(&"compute".into()) && callees.contains(&"msg".into()),
        "{callees:?}"
    );
    assert_eq!(
        col(&e.rows("cg callers add --depth 2"), "name"),
        ["compute", "main"]
    );
    // deeper than the graph is: it ends where the functions do
    assert_eq!(
        e.rows("cg callers add --depth 1000000000000"),
        e.rows("cg callers add --depth 2")
    );
    // a prototype Hex-Rays prints one parameter a line (past its 200
    // columns) stays as it is: the declarations start after its `{`
    e.ok("type apply add 'unsigned __int64 add(unsigned __int64 a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, unsigned __int64 a6, _QWORD *a7, _QWORD *a8, _QWORD *a9, _QWORD *a10, _QWORD *a11, _QWORD *a12, _QWORD *a13, _QWORD *a14)'");
    let c = e.ok("dec add");
    has(
        &c,
        &[
            "unsigned __int64 add(\n        unsigned __int64 a1,\n        __int64 a2,\n",
            "        _QWORD *a14)\n{\n",
        ],
    );
    assert!(!c.contains(",;") && !c.contains("a14);"), "{c}");
    // bytes IDA left undefined: a line for them, not a silent jump to the
    // next item, and how to make code of them
    e.ok("py 'import ida_bytes; ida_bytes.del_items(resolve(\"msg\") + 4, 0, 8)'");
    let o = e.run("dis msg+4 -n 2");
    assert_eq!(o.code, 0, "{o:?}");
    let lines: Vec<&str> = o.out.lines().collect();
    assert!(
        lines.len() == 3 && lines[1].ends_with("bytes undefined (no instruction, no data)"),
        "{o:?}"
    );
    has(&o.err, &["bytes IDA left undefined", "inside msg"]);
    e.ok("fn rm msg");
    has(&e.run("dis msg+4 -n 2").err, &["`rda fn create 00401161`"]);
}

#[test]
fn elf_data_and_search() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");

    // memory, symbols, strings
    assert_eq!(e.obj("mem read main 4")["hex"], "554889e5");
    let v = e.rows("mem read main --as u32 -n 2");
    assert_eq!(
        col(&v, "offset value"),
        ["0x0 0xe5894855", "0x4 0x10ec8348"]
    );
    // SIZE in bytes with --as: as many values as fit; T[N] reads N
    let v = e.rows("mem read main 16 --as u32");
    assert_eq!(col(&v, "offset"), ["0x0", "0x4", "0x8", "0xc"]);
    assert_eq!(e.rows("mem read main --as 'u64[2]'").len(), 2);
    e.fails("mem read main 16 --as u32 -n 2", 2, &["not both"]);
    // IDA reads 0xff where the database has no byte: past a segment's end, in .bss
    let o = e.run("mem read .bss-4 8");
    has(&o.out, &["\"hex\":\"00000000\""]);
    has(&o.err, &["4 of 8 bytes"]);
    for (read, rows, of) in [
        (".bss-8 --as u32 -n 4", 2, "2 of 4 values"),
        (".bss-8 --as ptr -n 4", 1, "1 of 4 values"),
        (".bss-8 --as 'struct { u32 a; }' -n 4", 2, "2 of 4 records"),
        // and a long answer says where it stops
        (
            "400000 --as 'struct { u8 a; }' -n 1489",
            1488,
            "1488 of 1489 records",
        ),
        (
            "400000 --as 'struct { u32 a[300]; }'",
            1,
            "first 256 elements of 300",
        ),
    ] {
        let o = e.run(&format!("mem read {read}"));
        assert_eq!(jsonl(&o.out).len(), rows, "{read}");
        has(&o.err, &[of]);
    }
    for r in ["8", "--as u32", "--as 'struct { u32 a; }'"] {
        e.fails(&format!("mem read .bss {r}"), 1, &["no bytes there"]);
    }
    assert!(e.rows("addr .bss")[0].get("value").is_none());
    assert!(col(&e.rows("mem map"), "name").contains(&".text".into()));
    assert_eq!(
        pick(&e.rows("addr main")[0], "kind public"),
        "function true"
    );
    assert_eq!(
        col(&e.rows("str ls marker"), "value"),
        ["an-e2e-marker-string"]
    );
    // text in no defined string may be in memory
    has(
        &e.run("str ls 'ELF no'").err,
        &["no defined string contains it: `rda find str 'ELF no'` searches memory too"],
    );
    // a header decoded field by field; a bare number is an address
    let h = e.rows("mem read 400000 --as Elf64_Ehdr");
    let field = |f: &str| h.iter().find(|r| r["field"] == f).unwrap()["value"].clone();
    assert_eq!(field("e_ident"), "\u{7f}ELF\u{2}\u{1}\u{1}");
    assert_eq!(
        [field("e_type"), field("e_machine"), h[1]["offset"].clone()],
        ["0x2", "0x3e", "0x10"]
    );
    e.fails("mem read 400000 --as Elf64_Ehdrr", 1, &["did you mean"]);
    // a layout given inline, a table of it one row per record, stored nowhere
    let types = e.ok("type ls --count");
    let ph = "struct { u32 type; u32 flags; u64 offset; ptr vaddr; ptr paddr; u64 filesz; u64 memsz; u64 align; }";
    let rows = e.rows(&["mem", "read", "0x400040", "--as", ph, "-n", "4"]);
    let py = e.ok(&[
        "py",
        "import struct; [hex(struct.unpack_from('<II6Q', ida_bytes.get_bytes(0x400040 + 56 * i, 56))[k]) \
         for i in range(4) for k in (0, 6)]",
    ]);
    let want: Vec<String> = rows
        .iter()
        .flat_map(|r| {
            [
                r["type"].as_str().unwrap().to_string(),
                r["memsz"].as_str().unwrap().to_string(),
            ]
        })
        .collect();
    assert_eq!(
        serde_json::from_str::<Vec<String>>(py.trim()).unwrap(),
        want
    );
    assert_eq!(
        col(&rows, "index address"),
        ["0 00400040", "1 00400078", "2 004000b0", "3 004000e8"]
    );
    let loads = e.rows(&[
        "mem",
        "read",
        "0x400040",
        "--as",
        &format!("{ph}[13]"),
        "-f",
        "type = 0x1",
    ]);
    assert!(
        loads.len() >= 2 && loads.iter().all(|r| r["vaddr"].is_string()),
        "{loads:?}"
    );
    e.fails(
        &["mem", "read", "0x400000", "--as", "struct { u32 x"],
        2,
        &["IDA can't read it as C"],
    );
    assert_eq!(e.ok("type ls --count"), types);
    // a memory dump's GOT holds the addresses the loader bound, which IDA
    // replaces with its placeholders: a note, and --file-bytes reads the file's
    let mut dumped = std::fs::read(e.work().join("hello")).unwrap();
    dumped[0x2fc8..0x2fd0].copy_from_slice(&0x7f00_1234_5000_u64.to_le_bytes());
    std::fs::write(e.work().join("dumped"), dumped).unwrap();
    let o = e.run("-d dumped mem read .got 16");
    has(
        &o.err,
        &[
            "1 pointer here (the first at 00403fc8) holds the loader's placeholder for imports, \
           where the input file holds addresses outside the image",
        ],
    );
    assert_eq!(
        col(
            &e.rows("-d dumped mem read .got --as ptr -n 2 --file-bytes"),
            "value"
        ),
        ["7f0012345000", "00000000"]
    );
    assert!(e.run("mem read .got 16").err.is_empty());
    e.fails(
        "-d dumped mem read .got --as 'struct { u64 a; }' --file-bytes",
        2,
        &["--file-bytes reads bytes, scalars and pointers"],
    );

    // search
    let h = e.rows("find const 0x1500000015 --halves -f 'kind = operand'");
    assert_eq!(col(&h, "half"), ["low", "high", "low", "high"]);
    // a half that is 0 is everywhere: with a small other half, refused
    e.fails(
        "find const 0x1500000000 --halves",
        2,
        &["halves are 0 and 0x15"],
    );
    // -f 'kind = …' narrows the search to what it keeps: the same rows
    let every = e.rows("find const 0x15 --limit 0");
    for (f, keep) in [
        ("kind = data", true),
        ("kind IN [operand, displacement]", false),
    ] {
        let some = e.rows(&["find", "const", "0x15", "--limit", "0", "-f", f]);
        let want: Vec<&Json> = every
            .iter()
            .filter(|r| (r["kind"] == "data") == keep)
            .collect();
        assert_eq!(some.iter().collect::<Vec<_>>(), want, "{f}");
    }
    // a value without halves (one of a loop's): the value itself, said so
    let small = e.run("find const 0x15 --halves --count");
    has(&small.err, &["so the value itself was looked for"]);
    assert_eq!(small.out, e.ok("find const 0x15 --count"));
    // more than 64 bits is no value, address or offset, not their low 64
    let wide = "0x10000000000000015 does not fit in 64 bits";
    e.fails("find const 0x10000000000000015", 2, &[wide]);
    for a in ["0x100000000004011a1", "main+0xffffffffffffffff"] {
        let why = " is no address: it doesn't fit in 64 bits";
        e.fails(&format!("fn get {a}"), 2, &[why]);
        e.fails(&format!("xref to {a}"), 2, &[why]);
    }
    // in data, a value's bytes count at its alignment: "e2e-" inside the
    // marker string, at an odd address, is a coincidence
    let odd = e.run("find const 0x2d653265");
    assert!(odd.code == 0 && odd.out.is_empty(), "{odd:?}");
    has(&odd.err, &["unaligned addresses in data are left out"]);
    assert_eq!(e.rows("find bytes '65 32 65 2d'")[0]["address"], "00402007");
    let c = e.rows("find const 0x15 -f 'kind = operand'");
    assert_eq!(col(&c, "loc"), ["main+0x8", "main+0xd"]);
    has(c[0]["text"].as_str().unwrap(), &["0x15"]);
    // case and spacing don't matter
    assert_eq!(
        col(&e.rows("find insn 'CALL   Compute'"), "loc"),
        ["main+0x12"]
    );
    let i = e.rows("find insn '^call +(add|mul)$' --regex");
    assert_eq!(col(&i, "text"), ["call add", "call mul"]);
    assert_eq!(loc_fns(&i), ["compute", "compute"]);
    assert_eq!(
        e.rows("find str e2e-marker --refs")[0]["refs"],
        json!(["msg+0x4"])
    );
    // raw memory in any case too; grep's -i changes nothing
    for find in ["find str ELF", "find str elf", "find str -i elf"] {
        assert_eq!(
            pick(&e.rows(find)[0], "address undefined"),
            "00400001 true",
            "{find}"
        );
    }
    assert_eq!(e.ok("find bytes '55 48 89 e5' --count").trim(), "6");
    // `loc` names the function: no field of its own but when asked
    assert!(!e.ok("find bytes '55 48 89 e5'").contains("function="));
    let f = e.rows("find bytes '55 48 89 e5' --fields function");
    assert_eq!(f.len(), 6);
    // a list cut short says so, under -q too
    let page = e.run_with("find bytes '55 48 89 ?5'", ("RDA_LIMIT", "1"));
    has(&page.err, &["1 rows: --limit 0 for all"]);
    assert_eq!(jsonl(&page.out).len(), 1, "{page:?}");
    has(
        &e.run_with("fn ls -q", ("RDA_LIMIT", "2")).err,
        &["rows: --limit 0 for all"],
    );
    // unset, the limit is a terminal's: a pipe gets every row, in pages
    // (100, then the rest), and a reader gone ends the search
    let all = e.run("-v find const 0");
    assert_eq!(
        jsonl(&all.out).len().to_string(),
        e.ok("find const 0 --count").trim()
    );
    assert!(jsonl(&all.out).len() > 100 && !all.err.contains("next page"));
    assert_eq!(all.err.matches("] find_const: ").count(), 2, "{}", all.err);
    let mut c = e.cmd("-v find const 0");
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    drop(child.stdout.take()); // `| head` that has its lines
    let head = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&head.stderr);
    assert!(
        head.status.success() && err.matches("] find_const: ").count() == 1,
        "{err}"
    );
    e.fails("find bytes '5 48'", 2, &[]);
}

#[test]
fn elf_py_formats_errors() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");

    // py: rows go through the list options; its code on stdin (no CODE, -, -F -)
    let p = e.rows(r#"py "[{'name': qualified(f), 'n': 1} for f in functions()]" -f 'name = add'"#);
    assert_eq!(p.len(), 1);
    assert_eq!(
        e.ok(r#"py "print(hx(resolve('main')))""#).trim(),
        "0x4011a1"
    );
    // an address as a number, as the other helpers take it
    assert_eq!(
        e.ok(r#"py "print(hx(func(resolve('main') + 4)), hx(resolve(0x4011a1)))""#)
            .trim(),
        "0x4011a1 0x4011a1"
    );
    for argv in ["py", "py -", "py -F -"] {
        let o = e.input(argv, "x = 20\nx + 1\n");
        assert!(o.code == 0 && o.out.trim() == "21", "{argv}: {o:?}");
    }
    // a script's words after --: args, and sys.argv as Python has it (the
    // worker's own back after)
    std::fs::write(
        e.work().join("argv.py"),
        "import sys\nprint(sys.argv, args)\n",
    )
    .unwrap();
    assert_eq!(
        e.ok("py -F argv.py -- 0x10 two").trim(),
        "['argv.py', '0x10', 'two'] ['0x10', 'two']"
    );
    assert!(!e.ok("py 'import sys; sys.argv[0]'").contains("argv.py"));
    // what the code printed before it raised, and the line it raised at
    let raised = e.input("py", "print('before')\nx = None\nx.y\n");
    assert_eq!(
        (raised.code, raised.out.as_str()),
        (1, "before\n"),
        "{raised:?}"
    );
    has(
        &raised.err,
        &["line 3 (`x.y`): AttributeError: 'NoneType' object has no attribute 'y'"],
    );
    std::fs::write(e.work().join("raise.py"), "x = 1\nprint(sys.argv)\n").unwrap();
    e.fails(
        "py -F raise.py",
        1,
        &[
            "raise.py line 2 (`print(sys.argv)`): NameError: name 'sys' is not defined",
            "tip: import sys first",
        ],
    );
    // a wrong name gets the names near it, with what they take: on a
    // module, on an object, in the namespace and its modules, in rda's own
    for (code, tips) in [
        (
            "ida_funcs.get_fun(0)",
            &["tip: ida_funcs.get_func(ea: ea_t) -> func_t *\n"][..],
        ),
        (
            "ida_funcs.get_func(resolve('main')).startEA",
            &["'func_t' object has no attribute 'startEA'\n  tip: func_t.start_ea = 0x"],
        ),
        (
            "get_func(0)",
            &["tip: ida_funcs.get_func(ea: ea_t) -> func_t *\n"],
        ),
        (
            "rda.funcs.insid(0)",
            &[
                "module 'rda.funcs' has no attribute 'insid'",
                "tip: rda.funcs.inside(f: int, symbols: bool = True) -> list[int]",
            ],
        ),
    ] {
        e.fails(&format!("py \"{code}\""), 1, tips);
    }
    // a path in an IDC expression, as BinExport is called with
    let idc = "import ida_expr\nv = ida_expr.idc_value_t()\n\
        ida_expr.eval_idc_expr(v, BADADDR, rda.binexport.idc(args[0]))\nv.c_str()";
    let path = "/home/zo\u{eb} \"q\"/a\\b";
    assert_eq!(e.ok(&["py", idc, "--", path]).trim(), path);
    let own = e.run("py \"raise AttributeError('mine')\"");
    assert!(!own.err.contains("tip:"), "{own:?}");
    // the workspace's script directory: -F NAME runs NAME.py from it, and
    // code imports from it as its files are now
    let re = e.work().join("re");
    std::fs::create_dir_all(&re).unwrap();
    std::fs::write(re.join("helper.py"), "def f():\n    return 1\n").unwrap();
    std::fs::write(
        re.join("count.py"),
        "import helper\nhelper.f() + int(args[0])\n",
    )
    .unwrap();
    e.fails("py -F count -- 2", 2, &["`scripts_dir` names a directory"]);
    e.ok("cfg set scripts_dir re --local");
    assert_eq!(e.ok("py -F count -- 2").trim(), "3");
    std::fs::write(re.join("helper.py"), "def f():\n    return 10\n").unwrap();
    assert_eq!(e.ok("py 'import helper; helper.f()'").trim(), "10");
    // a module from a folder under it, by a path of its own, stays loaded
    std::fs::create_dir_all(re.join("env")).unwrap();
    std::fs::write(re.join("env/kept.py"), "n = 1\n").unwrap();
    let env = re.join("env").display().to_string();
    e.ok(&[
        "py",
        "import sys; sys.path.append(args[0]); import kept; kept.n = 5",
        "--",
        &env,
    ]);
    assert_eq!(e.ok("py 'import kept; kept.n'").trim(), "5");
    e.fails("py -F nope", 2, &["nor nope(.py) in the scripts directory"]);
    e.ok("cfg unset scripts_dir --local");

    // piped, rows are compact unless a format is asked for (RDA_FORMAT,
    // here, is the `format` setting); a miss says so; a confirmation is text
    let c = e.run_with("fn ls main", ("RDA_FORMAT", "auto"));
    assert_eq!(
        c.out, "004011a1  main  (67)\n00404028  __libc_start_main  (8)\n",
        "{c:?}"
    );
    assert_eq!(
        e.run_with("fn ls zzz", ("RDA_FORMAT", "auto")).out,
        "no results\n"
    );
    // a list into a pipe comes a page at a time: a page after the last row
    // adds nothing, with a filter or when the rows end with a page
    let auto = ("RDA_FORMAT", "auto");
    let few = e.run_with("find bytes 00 -f 'loc ~ main'", auto).out;
    assert!(!few.is_empty() && !few.contains("no results"), "{few}");
    assert_eq!(
        e.run_with("find bytes 00 -f 'bytes = ff'", auto).out,
        "no results\n"
    );
    let first = e.rows("find bytes 00 --limit 100");
    let end = first[99]["address"].as_str().unwrap();
    let line = format!("find bytes 00 -f 'address <= 0x{end}'");
    let last = e.run_with(&line, auto);
    assert!(
        last.out.lines().count() == 100 && !last.out.contains("no results"),
        "{last:?}"
    );
    let c = e.run_with("xref to compute", ("RDA_FORMAT", "auto"));
    has(&c.out, &["from=004011b3  loc=main+0x12  kind=call"]);
    assert_eq!(
        e.run_with("save", ("RDA_FORMAT", "auto"))
            .out
            .lines()
            .count(),
        1
    );

    // batch: one lease, outputs under their lines
    let b = e.input(
        "batch",
        "# a comment\nfn get add\naddr msg --fields loc -o ids\n",
    );
    has(
        &b.out,
        &["# fn get add\n{", "# addr msg --fields loc -o ids\nmsg\n"],
    );
    let b = e.input("batch -", "fn get add --fields name\n");
    has(&b.out, &["# fn get add --fields name\n{\"name\":\"add\"}"]);

    // errors say what to do next; exit codes
    e.fails(
        "addr 0xdeadbeef",
        1,
        &["error: deadbeef is not in the database\n  tip: `rda mem map`"],
    );
    e.fails("fn get compte", 1, &["did you mean compute"]);
    e.fails("fn ls -f 'size >'", 2, &[]);
    e.fails("-d nope info", 2, &["hello"]);
    // the ida-nexus on PATH speaks rda's protocol; this rda, which `rda` is
    has(
        &e.ok("doctor"),
        &[
            &format!("protocol {}: idalib starts", rda::nexus::PROTOCOL),
            &format!(
                "{} at {}",
                env!("CARGO_PKG_VERSION"),
                env!("CARGO_BIN_EXE_rda")
            ),
        ],
    );
    // a key nothing reads, an alias in another table or a name mistyped;
    // a program, which a folder from elsewhere could bring
    let ws = e.work().join(".rda.toml");
    let was = std::fs::read_to_string(&ws).unwrap();
    std::fs::write(&ws, format!("{was}[worker]\nstray = \"hello\"\nidel = 3\n")).unwrap();
    let unknown = "/.rda.toml: unknown setting worker.idel, worker.stray (settings: ";
    e.fails("fn ls", 1, &[unknown, "aliases go under [db]"]);
    std::fs::write(&ws, format!("{was}[nexus]\ncmd = \"./run-me\"\n")).unwrap();
    let program = "nexus.cmd names a program, which no workspace sets";
    e.fails("fn ls", 1, &["/.rda.toml: ", program]);
    std::fs::write(&ws, &was).unwrap();
    e.fails("cfg set nexus.cmd ./run-me --local", 2, &[program]);
    // of many aliases, those like the name
    let many: String = (0..30).map(|i| format!("Kext_{i} = \"hello\"\n")).collect();
    std::fs::write(&ws, was.replace("[db]\n", &format!("[db]\n{many}"))).unwrap();
    let why = e.fails("-d kext_2x info", 2, &["(31 aliases, the closest Kext_2, "]);
    assert!(why.len() < 400, "{why}");
    std::fs::write(&ws, was).unwrap();
}

#[test]
fn elf_reopen_and_passes() {
    let e = Env::new(&["hello"]);
    let o = e.obj("open hello");

    // reopening the database: no new analysis, passes skipped
    assert_eq!(e.obj("open hello")["functions"], o["functions"]);

    // ls, status, close: the alias names the database, where IDA keeps it
    // with --all
    let l = e.rows("ls");
    assert_eq!(pick(&l[0], "open path idb"), "true hello -");
    assert!(e.rows("ls --all")[0]["idb"].is_string());
    assert_eq!(e.rows("status").len(), 1);
    e.ok("close");
    assert!(e.rows("status").is_empty());
    // closing a closed database starts nothing
    has(&e.ok("close"), &["is not open"]);
    assert!(e.rows("status").is_empty());
    // the next command starts IDA again on the saved database
    assert_eq!(e.obj("fn get main")["address"], "004011a1");

    // the record of the passes outgrows a netnode hash value (1024 bytes):
    // whole after a reopen, no pass runs again
    e.ok(r#"py "d = rda.recover.recorded(); d['stats']['pad'] = 'x' * 4000; rda.recover._record(d); 1""#);
    e.ok("save");
    e.ok("close");
    let o = e.run("xref to compute");
    assert!(o.code == 0 && o.err.is_empty(), "{o:?}");
    assert_eq!(
        e.ok(r#"py "len(rda.recover.recorded()['stats']['pad'])""#)
            .trim(),
        "4000"
    );

    // a pass a newer rda changed: the first command whose answer it could
    // change runs it first, as `rda open` does (a function list, before it,
    // doesn't), and says so once: up front with what it took last (-q
    // too: the caller waits that long), after it what it took
    e.ok(r#"py "import importlib; r = importlib.import_module(rda.__name__ + '.recover'); d = r.recorded(); d['passes']['pointers'] = 1; d['stats']['pass_seconds']['pointers'] = 400; r._record(d); 1""#);
    e.ok("save");
    e.ok("close");
    let o = e.run("fn ls main");
    assert!(o.code == 0 && o.err.is_empty(), "{o:?}");
    let o = e.run("xref to compute");
    assert!(o.code == 0 && o.out.contains("main+0x12"), "{o:?}");
    has(
        &o.err,
        &[
            "[rda] first, once: the recovery passes this database has yet to run (pointers), about 7 min; \
             the answer follows\n[rda] ran the recovery passes this database had yet to run (pointers) first, once (",
        ],
    );
    let o = e.run("xref to compute");
    assert!(o.code == 0 && o.err.is_empty(), "{o:?}");
    assert_eq!(
        e.ok(r#"py "import importlib; importlib.import_module(rda.__name__ + '.recover').recorded()['passes']['pointers']""#).trim(),
        "4"
    );
    e.ok(r#"py "import importlib; r = importlib.import_module(rda.__name__ + '.recover'); d = r.recorded(); d['passes']['pointers'] = 1; d['stats']['pass_seconds']['pointers'] = 40; r._record(d); 1""#);
    e.ok("save");
    e.ok("close");
    let o = e.run("xref to compute -q");
    assert_eq!(
        (o.code, o.err.as_str()),
        (
            0,
            "[rda] first, once: the recovery passes this database has yet to run (pointers), about 40 s; \
             the answer follows\n"
        ),
        "{o:?}"
    );
    e.ok("close");
    let o = e.run("fn get main");
    assert!(o.code == 0 && o.err.is_empty(), "{o:?}");

    // an export (and `prune`'s look for work) runs none: what the passes
    // change moves the baseline it compares with (`execs`: the segments,
    // which other images' names are found by)
    e.ok(r#"py "import importlib; r = importlib.import_module(rda.__name__ + '.recover'); d = r.recorded(); d['passes'].update(pointers=1, execs=0); r._record(d); 1""#);
    e.ok("save");
    e.ok("close");
    let o = e.run("export");
    assert!(o.code == 0 && o.err.is_empty(), "{o:?}");
    has(&o.out, &["nothing differs from the baseline"]);
    assert_eq!(
        e.ok(r#"py "import importlib; importlib.import_module(rda.__name__ + '.recover').recorded()['passes']['pointers']""#).trim(),
        "1"
    );
}

#[test]
fn input_gone() {
    // an alias whose input moved: its database answers (the store has a
    // copy of the file) and says so; a path no database came from fails
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    std::fs::rename(e.work().join("hello"), e.work().join("hello.moved")).unwrap();
    let o = e.run("-d hello fn get main -o json");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &["hello's input, ", "/hello, is gone: its database answers"],
    );
    let main: Json = serde_json::from_str(&o.out).unwrap();
    assert_eq!(main["name"], "main");
    e.fails("-d hello.gone info", 2, &["no database \"hello.gone\""]);
}

/// A command while another holds the IDA process in native code, and the
/// GIL with it (its HTTP server can't answer): it waits and says so; past
/// its `--timeout` it says why it gave up.
#[test]
fn busy_process() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    let hold = |secs: u32| {
        e.cmd(&[
            "py",
            &format!("import ctypes; ctypes.PyDLL(None).sleep({secs}); 1"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
    };
    // one hold for all: past --timeout 2 the first gives up (at about 3
    // s), the next waits out the rest (the note comes after 3 s waiting)
    let mut held = hold(10);
    std::thread::sleep(std::time::Duration::from_secs(1));
    // each names what the IDA process runs, and who asked for it
    let who = format!("(pid {})", held.id());
    e.fails(
        "--timeout 2 fn ls main",
        3,
        &[
            "busy for 2 s with another command: it is running `rda py 'import ctypes; ",
            &who,
        ],
    );
    // a signal (`timeout`'s SIGTERM, sent twice at once) stops one waiting
    // as Ctrl-C does
    let w = e
        .cmd("fn ls main")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    // SAFETY: kill takes a pid and a signal.
    unsafe { libc::kill(libc::pid_t::try_from(w.id()).unwrap(), libc::SIGTERM) };
    std::thread::sleep(std::time::Duration::from_millis(2));
    // SAFETY: as above.
    unsafe { libc::kill(libc::pid_t::try_from(w.id()).unwrap(), libc::SIGTERM) };
    let w = w.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&w.stderr);
    assert_eq!(
        (w.status.code(), err.trim()),
        (Some(130), "error: interrupted")
    );
    let o = e.run("fn ls main");
    assert!(
        o.code == 0
            && o.err
                .contains("waiting for the IDA process: it is running `rda py 'import ctypes; ")
            && o.err.contains(&who),
        "{o:?}"
    );
    held.wait().unwrap();
}

/// What a process whose database has no root node saves, IDA cannot open.
/// One rda starts is stopped without saving and another started; one found
/// in that state refuses commands but `export`.
#[test]
fn no_root_node() {
    let e = Env::new(&["hello"]);
    e.obj("open hello --name h");
    e.ok("cmt set main 'kept by the save'");
    e.ok("close");

    // a launcher whose first worker opens the save and has none
    let dir = e.dir.path();
    let nexus = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|d| d.join("ida-nexus"))
        .find(|p| p.is_file())
        .expect("ida-nexus on PATH");
    let script = std::fs::read_to_string(&nexus).unwrap();
    let shebang = script.lines().next().unwrap();
    let (marker, launcher) = (dir.join("without"), dir.join("ida-nexus-without"));
    std::fs::write(
        &launcher,
        format!(
            r#"{shebang}
import os, runpy, sys
if sys.argv[1:2] == ["worker"] and not os.path.exists({m:?}):
    import idapro
    opened = idapro.open_database
    def without(*a, **k):
        import ida_netnode
        rc = opened(*a, **k)
        ida_netnode.netnode("Root Node", 0, False).kill()
        open({m:?}, "w").close()
        return rc
    idapro.open_database = without
runpy.run_path({n:?}, run_name="__main__")
"#,
            m = marker.display().to_string(),
            n = nexus.display().to_string(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &launcher,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    e.ok(&["cfg", "set", "nexus.cmd", launcher.to_str().unwrap()]);
    let o = e.run("-v cmt ls");
    assert!(o.code == 0 && o.out.contains("kept by the save"), "{o:?}");
    assert!(marker.exists(), "the worker without one ran");
    has(&o.err, &["without its root node", "stopped without saving"]);
    e.ok("cfg unset nexus.cmd");

    // a worker found without it: what to do;
    // export still works
    e.ok(r#"py "import ida_netnode; ida_netnode.netnode('Root Node', 0, False).kill()""#);
    e.fails(
        "fn ls main",
        1,
        &[
            "this database has no root node",
            "`rda export --out FILE`",
            "`rda close --no-save`",
        ],
    );
    has(&e.ok("export"), &["kept by the save"]);
    e.ok("close --no-save");
    assert_eq!(e.rows("cmt ls")[0]["text"], "kept by the save");
}

#[test]
fn lists_and_batches_keep_what_was_asked() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // a match that would run on into the next line is one of its own line
    let all = e.rows("find insn --regex '^call'").len();
    assert_eq!(e.rows(r"find insn --regex '^call\s+[^#]+$'").len(), all);
    // --limit says how much to read where -n would; a filter keeps some
    let words = |a: &str| e.rows(&format!("mem read .rodata --as u8 {a}")).len();
    assert_eq!(words("--limit 6"), 6);
    assert_eq!(words("--limit 6 -f 'value != 0x300'"), 6);
    assert_eq!(e.rows("mem read .rodata 8 --as u8 --limit 3").len(), 3);
    // a failed function is said, whatever a filter keeps
    let o = e.run("fn mem compute nosuch -f 'kind = store'");
    assert_eq!(o.code, 0, "{o:?}");
    has(&o.err, &["nosuch: no address or name matches"]);
    e.fails("fn mem nosuch", 1, &["nosuch: "]);
    // and leaves the file it would write as it was
    std::fs::write(e.work().join("f.c"), "kept").unwrap();
    e.fails("dec nosuch --out f.c", 1, &["nosuch: "]);
    assert_eq!(e.file("f.c"), "kept");
    // a regular expression only rda reads: every function is searched
    assert_eq!(
        col(&e.rows(r"fn ls '^[[:alpha:]]{3}$'"), "name"),
        ["add", "mul", "msg"]
    );
    // `dec -`: a line's first column, spaces in it and all
    e.ok(
        "py \"import ida_name; ida_name.set_name(rda.target.resolve('add'), '-[Pair add: to:]')\"",
    );
    let o = e.input("dec -", "-[Pair add: to:]\nmul  00401176  12\n");
    has(&o.out, &["// -[Pair add: to:] @ ", "// mul @ "]);
    has(&e.input("fn mem - --depth 1", "compute\n").err, &[]);
    // a field the first rows lack
    let o = e.run("fn ls --fields mangled --limit 2");
    assert_eq!(o.code, 0, "{o:?}");
    has(&o.err, &["--fields mangled: none of these rows has it"]);

    // a batch: a line that can't be split is that line's failure, a line's
    // own format wins, a word that starts with # begins a comment
    let o = e.input(
        "--json batch - --keep-going",
        "fn ls 'x\nfn ls --limit 1 -o tsv # the first\ncfg get limit\n",
    );
    assert_eq!(o.code, 1, "{o:?}");
    has(
        &o.err,
        &["error: line 1: unclosed '", "1 command failed: line 1"],
    );
    has(&o.out, &["name\taddress\tsize\n", "# cfg get limit\n"]);
    let o = e.input("batch -", "fn ls --limit 1 -o json\ncfg get limit\n");
    has(&o.out, &["]\n# cfg get limit\n"]);
    // its own -q and --timeout too, which the lines after it don't get
    let o = e.input(
        "batch -",
        "dec comput -q --timeout 200\ndec mai\ndec comput -q\npy '[rda.ctx.current().timeout <= 100]'\n",
    );
    assert_eq!(o.code, 0, "{o:?}");
    lacks(&o.err, &["no name is 'comput'"]);
    has(&o.err, &["no name is 'mai': took main"]);
    has(&o.out, &["<= 100]'\n[true]\n"]);
}

#[test]
fn text_in_memory() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // text IDA made no string of, across the 1 MB a step reads, in a new
    // segment: 8-bit, UTF-16, UTF-32
    e.ok(&[
        "py",
        "import ida_segment as S; at = 0x10000000; size = 0x280000; \
         S.add_segm(0, at, at + size, '.blob', 'DATA'); data = bytearray(b'\\xff' * size); \
         put = lambda o, b: data.__setitem__(slice(o, o + len(b)), b); \
         put(0xffffa, b'Straddles the step'); put(0x1ffff8, 'Wide straddler'.encode('utf-16-le')); \
         put(0x210000, 'Widest'.encode('utf-32-le')); put(0x220001, b'abcabcab'); \
         put(0x27fffa, b'at end'); ida_bytes.put_bytes(at, bytes(data)); 1",
    ]);
    let find = |t: &str| col(&e.rows(&["find", "str", t]), "address value encoding");
    assert_eq!(find("DLES THE"), ["100ffffa Straddles the step -"]);
    assert_eq!(find("straddler"), ["101ffff8 Wide straddler utf-16"]);
    assert_eq!(find("widest"), ["10210000 Widest utf-32"]);
    assert_eq!(find("at end"), ["1027fffa at end -"]);
    // one row a run; a text too short to be kept, and one that is no ASCII
    assert_eq!(find("bcab"), ["10220001 abcabcab -"]);
    assert_eq!(find("cab"), ["10220001 abcabcab -"]);
    assert!(find("é").is_empty());
    // kept until the bytes change: a rename is no change of them
    let reads = || e.ok("py 'id(next(iter(rda.rawtext._cache[\"segs\"].values())))'");
    let was = reads();
    e.ok("sym rename add plus");
    find("widest");
    assert_eq!(reads(), was);
    e.ok("patch bytes 0x10210000 57");
    e.ok("patch bytes 0x10220001 'aa aa'");
    assert!(find("abcabcab").is_empty());
    assert_eq!(find("cabcab"), ["10220003 cabcab -"]);
    e.ok("undo");
    assert_eq!(find("abcabcab"), ["10220001 abcabcab -"]);
    // an index's build interrupted (a deadline, Ctrl-C) part way through a
    // step: the next one answers as if it had not been
    let consts = e.rows("find const 0x10");
    e.ok(&[
        "py",
        "import importlib, array; R = rda.rawtext; C = importlib.import_module(rda.__name__ + '.codeindex'); \
         R._cache['segs'].clear(); C._cache.clear(); left = [40]\n\
         def stop(*a):\n    left[0] -= 1\n    if not left[0]: raise KeyboardInterrupt\n    return array.array(*a)\n\
         R.array = stop; segs = [rda.ida.seg(0x10000000)]\n\
         for n in range(4, 8):\n    left[0] = n\n    try: R.build(segs, lambda: False, False)\n    except KeyboardInterrupt: pass\n\
         R.array = array.array; add = C.Operands.add\n\
         def part(self, h, i, j):\n    add(self, h, i, (i + j) // 2); raise KeyboardInterrupt\n\
         C.Operands.add = part\n\
         for s in C.spans('operands'):\n    try: s.step('operands', None)\n    except KeyboardInterrupt: pass\n\
         C.Operands.add = add; heads = rda.ida.heads\n\
         C._cache.clear()\n\
         def some(a, b):\n    yield from list(heads(a, b))[:5]; raise KeyboardInterrupt\n\
         rda.ida.heads = some\n\
         for s in C.spans('operands'):\n    try: s.read_heads(None)\n    except KeyboardInterrupt: pass\n\
         rda.ida.heads = heads",
    ]);
    assert_eq!(find("abcabcab"), ["10220001 abcabcab -"]);
    assert_eq!(find("at end"), ["1027fffa at end -"]);
    assert_eq!(e.rows("find const 0x10"), consts);
    assert!(!consts.is_empty());
    // a table of names: a `char *` as its text, a `ptr` as what it points at
    e.ok(&[
        "py",
        "B = ida_bytes; B.put_qword(0x10000000, 0x10000040); B.put_dword(0x10000008, 7); \
         B.put_qword(0x10000010, 0x10000060); B.put_dword(0x10000018, 8); \
         B.put_bytes(0x10000040, b'alpha\\0'); B.put_bytes(0x10000060, b'\\xff\\xfe\\0')",
    ]);
    let table = |t: &str| {
        let a = format!("struct {{ {t} name; u64 id; }}");
        col(
            &e.rows(&["mem", "read", "0x10000000", "--as", &a, "-n", "2"]),
            "name id",
        )
    };
    assert_eq!(table("char *")[0], "alpha 0xffffffff00000007");
    assert!(!table("char *")[1].starts_with("alpha"), "no text there");
    assert_eq!(table("ptr")[0], ".blob+0x40 0xffffffff00000007");
    // a page the defined strings fill reads no memory
    let o = e.run("find str e --limit 1");
    assert_eq!((o.code, jsonl(&o.out).len()), (0, 1), "{o:?}");
}
