//! Memory accesses: at an offset from any pointer, by an index, a member's,
//! a function's own and those of what it calls.

use super::*;

/// offsets.cpp: an offset for each function; read from AArch64's
/// instructions, and from Hex-Rays' microcode on every other processor.
#[test]
fn an_offset_from_any_pointer() {
    let of = [
        ("0x110", "reads read"),
        ("0x120", "writes write"),
        ("0x130", "writes_float write"),
        ("0x140", "sets read,sets write"),
        ("0x150", "adds read,adds write"),
        ("0x160", "through_a_field read"),
        ("0x170", "of_a_result read"),
        ("0x180", "after_a_call read"),
        ("0x190", "either read"),
        ("0x1a4", "one_of_two read"),
        ("0x1b0", "one_of_two read"),
        ("0x1c0", "in_a_loop write"),
        ("0x1d0", "of_an_array read"),
        ("0x1d8", ""),
        ("0x260", "of_a_grid read"),
        ("0x270", "of_what_a_call_wrote read"),
        ("0x280", "before_and_after read"), // and not at 0x2c0: the call gave it another
        ("0x290", "before_and_after read"),
        ("0x2a0", "of_the_second read"),
        ("0x2b0", "of_the_second read"),
        ("0x2c0", "of_its_bits read"),
        ("0x350", "of_what_a_call_kept read"),
        ("0x3d0", ""), // `n` was 2 before the call
        ("0x360", "of_what_is_pointed_to read"),
        ("0x3e0", ""),
        ("0x370", "of_a_difference read"),
        ("0x400", "of_a_cube read"),
        ("0x300", "in_a_leaf read"),
        ("0x310", "in_a_leaf read"),
        ("0x320", "in_a_leaf write"),
        ("0x330", "in_a_leaf read"),
        ("0x340", "in_a_leaf read"),
        ("0x204", "in_a_case read"),
        ("0x214", "in_a_case read"),
        ("0x224", "in_a_case write"),
        ("0x234", "in_a_case read"),
        ("0x244", "in_a_case read"),
        ("0x250", "when_thrown write,when_thrown write"),
    ];
    let objects = [
        ("offsets_x86_64.o", ["rdi", "rsi"]),
        ("offsets_i386.o", ["arg_0", "arg_4"]),
        ("offsets_armv7.o", ["R0", "R1"]),
        ("offsets_aarch64.o", ["X0", "X1"]),
        ("offsets_mips.o", ["$a0", "$a1"]), // a global's address in two halves
        ("offsets_static.o", ["rdi", "rsi"]), // in a register's low half
        ("offsets_kernel.o", ["rdi", "rsi"]), // in the access itself
        ("offsets.so", ["rdi", "rsi"]),     // or read from the global offset table
    ];
    let e = Env::new(&objects.map(|(object, _)| object));
    for (object, [first, second]) in objects {
        e.obj(&format!("open {object}"));
        let ask = |at: &str| e.rows(&format!("-d {object} xref to {at}"));
        for (off, want) in of {
            let rows = ask(&format!("'*($p + {off})'"));
            let got: Vec<_> = rows
                .iter()
                .map(|r| {
                    let f = r["loc"].as_str().unwrap().split('+').next().unwrap();
                    format!("{f} {}", r["kind"].as_str().unwrap())
                })
                .collect();
            assert_eq!(got.join(","), want, "{object} {off}");
        }
        // where the pointer came from, what is written, an index
        assert_eq!(
            col(&ask("'*($p + 0x224)'"), "expr value base"),
            [format!("{first}+0x224 0x3 on entry")]
        );
        assert_eq!(
            col(&ask("'*($p + 0x250)'"), "expr value base"),
            vec![format!("{first}+0x250 0x1 on entry"); 2]
        );
        assert_eq!(
            col(&ask("'*($p + 0x1c0)'"), "expr k"),
            [format!("{first}+0x1c0+0x40*k 0")]
        );
        has(
            &e.run(&format!("-d {object} xref to '*($p + 0x1d8)'")).err,
            &[
                "1 more access reaches *($p + 0x1d8) only through an index",
                "(k=2)",
            ],
        );
        // the arguments, in the first block too, and a pointer a call was given the address of
        assert_eq!(
            col(&ask("'*($p + 0x2a0)'"), "expr base"),
            [format!("{second}+0x2a0 on entry")]
        );
        for (off, from) in [("0x270", "loaded"), ("0x280", "loaded"), ("0x290", "on")] {
            let base = col(&ask(&format!("'*($p + {off})'")), "base");
            assert!(base[0].starts_with(from), "{object} {off}: {base:?}");
        }
        // what a call may have changed, or another turn of the loop, is no constant
        for off in ["0x350", "0x360", "0x370"] {
            let expr = col(&ask(&format!("'*($p + {off})'")), "expr");
            assert_eq!(expr, [format!("{first}+{off}+0x40*k")], "{object}");
        }
        // an array's field, whatever its elements' size, or where its index starts
        for (array, size) in [("six", "0x18"), ("seven", "0x1c")] {
            assert_eq!(
                loc_fns(&ask(&format!("'*(&{array} + {size}*$k + 4)'"))),
                [
                    format!("of_{array}"),
                    format!(
                        "of_{array}_{}",
                        if array == "six" {
                            "before"
                        } else {
                            "from_the_last"
                        }
                    )
                ],
                "{object}"
            );
        }
        // one of two, each at its place
        for at in ["primes+0xc", "primes+0x10"] {
            let rows = ask(&format!("{at} -f 'kind = read'"));
            assert_eq!(loc_fns(&rows), ["of_either_entry"], "{object} {at}");
        }
        // a global's, by an index the code bounds
        let last = ask("table+0x1c");
        assert_eq!(loc_fns(&last), ["of_a_table"], "{object}: {last:?}");
    }
}

/// What the processor's odder instructions read and write, as the comments
/// in accesses_*.s have it.
#[test]
fn an_instruction_reads_and_writes() {
    let e = Env::new(&["accesses_x86_64.o", "accesses_armv7.o"]);
    for (object, source) in [
        (
            "accesses_x86_64.o",
            include_str!("../fixtures/accesses_x86_64.s"),
        ),
        (
            "accesses_armv7.o",
            include_str!("../fixtures/accesses_armv7.s"),
        ),
    ] {
        e.obj(&format!("open {object}"));
        let mut wrong = vec![];
        for (code, says) in source.lines().filter_map(|l| l.split_once("//: ")) {
            let (off, want) = says.split_once(' ').unwrap_or((says, ""));
            let rows = e.rows(&format!("-d {object} xref to '*($p + {off})'"));
            let lost = col(&rows, "base").iter().any(|b| b == "unknown");
            if lost || col(&rows, "kind size").join(",") != want {
                wrong.push(format!("{}: {rows:?}", code.trim()));
            }
        }
        assert!(wrong.is_empty(), "{object}\n{}", wrong.join("\n"));
    }
}

/// `table[i]` reaches a variable past `table` only where nothing bounds `i`.
#[test]
fn an_index_the_code_bounds() {
    let e = Env::new(&["masks.o", "index.o"]);
    e.obj("open masks.o");
    let users = |at: &str| loc_fns(&e.rows(&format!("xref to {at} --all -f 'kind = read'")));
    let last = users("table+0xc");
    let bounded = ["by_and", "by_ubfx", "by_shift", "by_field"];
    let more = [
        "by_byte", "by_none", "by_list", "by_post", "by_wrap", "by_down",
    ];
    assert_eq!(last, [&bounded[..], &more[..]].concat());
    // of a byte's 256, and of any number; 64 bytes at once
    assert_eq!(
        users("after"),
        ["by_byte", "by_none", "by_list", "by_wrap", "by_down"]
    );
    // an index that starts again at 0; one counted down to it
    assert_eq!(users("table")[8..], ["by_wrap", "by_down"]);

    // an offset made in parts, one shifted (`ADD X8, X0, #0x10,LSL#12`)
    let at = |off: &str, by: &str| {
        col(
            &e.rows(&format!(
                "xref to '*($p + {off})' --all -f 'function ~ {by}'"
            )),
            "loc expr",
        )
    };
    assert_eq!(at("0x11540", "far_"), ["far_up+0x8 X0+0x11540"]);
    assert_eq!(at("0x540", "far_"), ["far_down+0x8 X0+0x540"]);
    assert_eq!(at("0x1550", "far_"), [""; 0]);
    // a pointer checked, or null, is still that pointer; a vtable's slot is
    // no structure's field
    let o = e.run("xref to '*($p + 0x480)'");
    assert_eq!(
        col(&jsonl(&o.out), "loc expr"),
        [
            "by_bounds+0x14 X0+0x480",
            "by_null+0xc X0+0x480",
            "by_turns+0x8c p+0x480",
            "by_probe+0x14 X2+0x480",
            "by_sum+0xc p+0x480",
            "by_cases+0x90 X3+0x480+0x10*k",
            "by_held X20+0x480",
            "by_first X0+0x480+0x10*k"
        ]
    );
    has(
        &o.err,
        &[
            "1 more access reaches *($p + 0x480) only through an index",
            "1 more access reaches *($p + 0x480) through a signed pointer (a vtable's slot, most likely), \
           a read: by_vtable+0x14; --all lists it",
        ],
    );
    assert_eq!(
        at("0x480", "by_"),
        [
            "by_vtable+0x14 X9+0x480",
            "by_bounds+0x14 X0+0x480",
            "by_null+0xc X0+0x480",
            "by_turns+0x8c p+0x480",
            "by_probe+0x14 X2+0x480",
            "by_sum+0xc p+0x480",
            "by_cases+0x90 X3+0x480+0x10*k",
            "by_held X20+0x480",
            "by_first X0+0x480+0x10*k",
            "by_down+0x1c X0+0x680-0x40*k"
        ]
    );

    // a bound the code changes after it: less a number, added in a loop, in a
    // variable another function gets the address of, three in one
    e.obj("open index.o");
    let users = |at: &str| loc_fns(&e.rows(&format!("-d index.o xref to {at} -f 'kind = read'")));
    for (at, user) in [
        ("letters+4", "letter"),
        ("steps+0x20", "walk"),
        ("given+0x20", "changed"),
        ("grid+0x44", "tile"),
        // `cells[(op >> 4) - 1][op & 3].b`: each `b`
        ("cells+4", "above"),
        ("cells+0x34", "above"),
        ("cells+0x44", "above"),
    ] {
        assert_eq!(users(at), [user], "{at}");
    }
}

/// walks.c: a loop over one table names the next (its end), and belongs to
/// its own; so do an index from below and one into an array in a record.
#[test]
fn a_table_and_the_next() {
    let e = Env::new(&["walks_x86_64", "walks_x86_64.o", "walks_aarch64.o"]);
    for object in ["walks_x86_64", "walks_aarch64.o"] {
        e.obj(&format!("open {object} --name {object}"));
        e.obj(&format!(
            "-d {object} type apply big 'unsigned __int64[40000]'"
        ));
        let ask = |at: &str| {
            // IDA's own reference to a loop's end has no `expr`
            let o = e.run(&format!("-d {object} xref to {at} -f 'kind != offset'"));
            assert_eq!(o.code, 0, "{object} {at}: {o:?}");
            (jsonl(&o.out), o.err)
        };
        for (at, by) in [
            ("nodes+4", vec!["up", "from_the_last", "of_two"]),
            ("nodes+0x140", vec!["up_to_0", "one"]),
            ("nodes+0x3f8", vec!["down"]),
            ("behind+8", vec!["behinds"]),
            ("pair+0x14", vec!["set_pair", "get_pair"]),
            ("tab+0x14", vec!["get_tab", "of_two"]),
            ("'*(&tab + 0x10*$k)'", vec!["tab_before"]),
            ("recs+0x1c", vec!["in_a_record", "in_each", "words"]),
            ("last+4", vec!["after_the_last"]),
            ("last+0x1c", vec!["after_the_last"]),
            ("chars+0x140", vec!["by_char", "by_rest"]),
            ("chars+0x1fc", vec!["by_char"]), // by_rest at 71, in a note
            ("big[0x4000]", vec!["of_many"]),
            ("big+0x168", vec!["of_many", "by_minus"]),
            (
                "big+0x900",
                if object.ends_with(".o") {
                    vec!["of_many", "copies"]
                } else {
                    vec!["of_many"]
                },
            ), // no memcpy linked
            ("sums+0x10", vec!["adds", "sum"]),
            ("'*($p + 0x760)'", vec!["of_a_moved_pointer"]),
            ("'*($p + 0x7f8)'", vec!["of_a_slot"]),
            ("'*($p + 0x838)'", vec!["of_a_slot"]), // `p + 0x40`, if the store left it
        ] {
            assert_eq!(loc_fns(&ask(at).0), by, "{object} {at}");
        }
        // each row of the table; a walk by words is no record's
        let (rows, note) = ask("'*(&nodes + 0x10*$k + 4)'");
        assert_eq!(loc_fns(&rows).last().unwrap(), "of_two", "{rows:?}");
        assert_eq!(note, "", "{object}");
        let (rows, note) = ask("'*(&recs + 0x14*$k + 8)'");
        assert!(!loc_fns(&rows).contains(&"words".to_string()), "{rows:?}");
        has(&note, &["in steps of another size than 0x14", "words+"]);
        // nothing of `before`, nor of `tab` through a pointer to `pair`
        assert!(ask("before+4").0.is_empty(), "{object}");
        let other = e.rows(&format!("-d {object} xref to tab+0x14 --all -f other"));
        assert!(
            loc_fns(&other).contains(&"get_pair".to_string()),
            "{object}: {other:?}"
        );
        // what a pair of stores writes, and an exchange
        let value = |at: &str| {
            let rows = e.rows(&format!(
                "-d {object} xref to '*($p + {at})' -f 'kind = write'"
            ));
            col(&rows, "value").join(",")
        };
        assert_eq!([value("0x100"), value("0x108")], ["0", "-"], "{object}");
        assert_eq!(
            value("0x214"),
            if object.ends_with('4') {
                "&= 0xfffffffb"
            } else {
                "-"
            }
        );
        e.ok(&format!("-d {object} close --no-save"));
    }
    // an undefined table, whose size nothing says: IDA puts them 8 bytes apart
    for object in ["walks_x86_64.o", "walks_aarch64.o"] {
        e.obj(&format!("open {object} --name {object}"));
        let rows = e.rows(&format!(
            "-d {object} xref to '*(&nodes_of_theirs + 0x10*$k + 8)'"
        ));
        assert_eq!(loc_fns(&rows), ["of_their_nodes"], "{object}");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// reach.c: one answer for one program, whatever the processor and the
/// kind of file: an index of few bits, one below 0, a table chosen by its
/// address, an address left a number, an undefined symbol's.
#[test]
fn an_index_in_every_shape() {
    let objects = [
        "reach_x86_64.o",
        "reach_i386.o",
        "reach_i386",
        "reach_aarch64.o",
        "reach_armv7.o",
        "reach_riscv64.o",
        "reach.so",
        "reach_static",
    ];
    let e = Env::new(&objects);
    for object in objects {
        e.obj(&format!("open {object} --name {object}"));
        let ask = |at: &str| e.rows(&format!("-d {object} xref to {at}"));
        for (at, by) in [
            ("wide+0x34", vec!["inside"]), // nor `a_field`, whose offset is this address in reach.so
            ("tab+0x10", vec!["by_16", "either"]),
            ("tab+0x14", vec!["either"]),
            ("tab+0xf90", vec!["down_to_4", "a_quarter"]),
            ("tab+0xfa4", vec!["a_quarter"]),
            ("tab+0x1010", vec!["down_to_4", "a_quarter"]),
            ("tab+0x1014", vec!["a_quarter", "five_times"]),
            ("cells+0x40", vec!["either"]),
            ("cells+0x110", vec!["cleared"]),
            ("theirs+0x10", vec!["of_theirs", "of_a_letter"]),
            ("others+4", vec!["of_others"]),
        ] {
            let linked = ["cells+0x110", "theirs+0x10", "others+4"].contains(&at);
            if linked && object == "reach_static" || object == "reach_i386" && at == "others+4" {
                continue; // memset and the undefined symbols are at 0 there
            }
            assert_eq!(loc_fns(&ask(at)), by, "{object} {at}");
        }
        let numbers = ask("cells+0x220");
        assert_eq!(col(&numbers, "value"), ["0x8000000"], "{object}");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// signs.c: a number loaded with its sign goes below the element its table
/// is reached from, `c | 0x20` of one too, and one without a sign doesn't.
#[test]
fn an_index_loaded_with_its_sign() {
    let objects = ["signs_aarch64.o", "signs_x86_64.o", "signs_riscv64.o"];
    let e = Env::new(&objects);
    for object in objects {
        e.obj(&format!("open {object} --name {object}"));
        for (at, by) in [
            ("tab+0x180", vec!["by_short", "by_char", "by_lower"]),
            (
                "tab+0x2c0",
                vec!["by_short", "by_char", "by_byte", "by_lower"],
            ),
            ("before+0x80", vec![]),
        ] {
            let rows = e.rows(&format!("-d {object} xref to {at}"));
            assert_eq!(loc_fns(&rows), by, "{object} {at}");
        }
        e.ok(&format!("-d {object} close --no-save"));
    }
}

#[test]
fn refs_tree() {
    let e = Env::new(&["tree.o"]);
    e.obj("open tree.o");
    let fields = "function depth kind expr value cond";
    // each row says what it runs under; a system register is a row
    let rows = e.rows("fn mem start");
    assert_eq!(
        col(&rows, "kind expr cond"),
        [
            "load a1+0x10 if ((a2 & 1) != 0)",
            "load a1+0x10 if (a2 >> 4 >= 1); do while (v6 != v5)",
            "load a1+0x10 do while ((result & 1) == 0)",
        ]
    );
    // two calls deep, in the C's order, each callee's rows at its call:
    // what the caller passes put in for a parameter when it is known (a
    // constant, the caller's own parameter), the callee's name when not
    // (wr's offset a2: start's local v5); a call in a loop's condition
    // puts the loop in the callee's cond (a poll)
    let w = "*(a1+0x10)";
    assert_eq!(
        col(&e.rows("fn mem start --depth 2"), fields),
        [
            "_enable 1 load a1+0x10 - -".to_string(),
            format!("_wr 2 store {w}+0x8114 1 -"),
            "_enable 1 store CPM_PWRDN_CTL 1 -".into(),
            "_start 0 load a1+0x10 - if ((a2 & 1) != 0)".into(),
            format!("_wr 1 store {w}+0x8118 a2 if ((a2 & 1) != 0)"),
            "_start 0 load a1+0x10 - if (a2 >> 4 >= 1); do while (v6 != v5)".into(),
            format!("_wr 1 store {w}+0x100+a2 0 if (a2 >> 4 >= 1); do while (v6 != v5)"),
            "_start 0 load a1+0x10 - do while ((result & 1) == 0)".into(),
            format!("_rd 1 load {w}+0x811c - do while ((result & 1) == 0)"),
        ]
    );
    // a local set to one constant or another (Hex-Rays puts in one
    // constant itself): put in as both, down the tree
    assert_eq!(
        col(
            &e.rows("fn mem reset --depth 2"),
            "function depth expr value"
        ),
        [
            "_enable 1 a1+0x10 -",
            "_wr 2 *(a1+0x10)+0x8114 0x1f or 0x3f",
            "_enable 1 CPM_PWRDN_CTL 0x1f or 0x3f",
            "_reset 0 a1+0x10 -",
            "_wr 1 *(a1+0x10)+0x8200 0x1f or 0x3f",
        ]
    );
    // one deep stops at enable's call of wr; an accessor's calls are rows
    // with their arguments, and aren't followed
    let o = e.run("fn mem start --depth 2");
    assert!(!o.err.contains("not followed"), "{o:?}");
    let via = e.rows("fn mem start --depth 1 --via rd");
    assert_eq!(
        col(&via, "function kind expr")[..3],
        [
            "_enable load a1+0x10",
            "_enable store CPM_PWRDN_CTL",
            "_start load a1+0x10",
        ]
    );
    assert_eq!(
        col(&via, fields).last().map(String::as_str),
        Some("_start 0 call rd(*(a1+0x10), 0x811C) - do while ((result & 1) == 0)")
    );
    assert!(!col(&via, "function").contains(&"_rd".to_string()));
    e.fails("dec start --depth 1", 2, &["rda fn mem FUNC --depth N"]);
    // in slices, the walk goes on where the last left it: one function
    // decompiled a slice (a slice of no time), the tree whole
    let sliced = "import importlib
m = lambda n: importlib.import_module(rda.__name__ + '.' + n)
t, c = m('reftree'), m('ctx').current()
roots = [m('target').function('start')]
t._fns.clear()
c.slice = 0
k, got = 0, t.prepare(roots, 2, {}, True)
while isinstance(got, str) and k < 50:
    k, got = k + 1, t.prepare(roots, 2, {}, False)
c.slice = 1e9
(k, got == t.prepare(roots, 2, {}, True), len(got))";
    assert_eq!(e.ok(&["py", sliced]).trim(), "[3,true,4]");
}

#[test]
fn refs_from_below() {
    let e = Env::new(&["calls"]);
    e.obj("open calls");
    // data nothing refers to (inside the string "door"): the nearest
    // address below that something does, as code may step a register from it
    let o = e.run("xref to 0x402015");
    assert!(o.code == 0 && o.out.is_empty(), "{o:?}");
    has(
        &o.err,
        &[
            "nothing refers to 00402015, but 00402013, the start of the item holding it, is taken at ring+0x3a: a register stepped from there",
            "(`rda xref to 00402013`)",
        ],
    );
    has(
        &e.run("find const 0x402015").err,
        &["no instruction or data holds 0x402015; as an address, 00402013, the start of the item"],
    );
    // with references, or inside code, nothing about below
    let o = e.run("xref to 0x402013");
    assert!(!o.out.is_empty() && o.err.is_empty(), "{o:?}");
    assert!(!e.run("xref to ring+0x3b").err.contains("below"));
}

#[test]
fn member_refs() {
    let e = Env::new(&["fields"]);
    e.obj("open fields");
    e.ok("type create 'struct flags { unsigned ready : 1; unsigned mode : 3; unsigned level : 4; unsigned char tag; };
          union word { unsigned int all; struct { unsigned short lo, hi; } half; };
          struct box { int id; union word w; };'");
    for a in [
        "mode_of 'int (struct flags *f)'",
        "tag_of 'int (struct flags *f)'",
        "set_mode 'void (struct flags *f, int m)'",
        "hi_of 'int (struct box *b)'",
        "g_box box",
    ] {
        e.ok(&format!("type apply {a}"));
    }
    let access = |f: &str| {
        let r = e.rows(&["fn", "mem", f]);
        assert_eq!(r.len(), 1, "{f}: {r:?}");
        pick(&r[0], "kind size base offset field")
    };
    // a bitfield: its first byte (IDA 9.5's `m` is its bit offset)
    assert_eq!(access("mode_of"), "load 4 f 0x0 flags.mode");
    assert!(access("tag_of").ends_with(" flags.tag"));
    assert_eq!(access("set_mode"), "store 4 f 0x0 flags.mode");
    // through nested members, a union's among them: one access, of the last
    assert_eq!(access("hi_of"), "load 2 b 0x6 box.w.half.hi");
    assert_eq!(access("g_hi"), "load 2 g_box 0x6 box.w.half.hi");
    // xref to a member: accesses to its members too, each naming which
    let x = e.rows("xref to box.w --fields function,kind,field");
    assert_eq!(col(&x, "function kind field"), ["hi_of read box.w.half.hi"]);
    e.fails(
        "xref to flags.field_8",
        1,
        &[
            "flags has no member field_8 (its members: ready, mode, level, tag)",
            "`rda type field flags 0x8 NAME TYPE`",
        ],
    );
    let x = e.rows("xref to flags.mode --fields function,kind");
    assert_eq!(col(&x, "function kind"), ["mode_of read", "set_mode write"]);
    // `s[3].n`: of an array, or no `n` at all but a member of what is around `*s`
    e.ok("type create 'struct small { unsigned short n; };'");
    e.ok("type apply hi_of 'int (struct small *s)'");
    let r = e.rows("fn mem hi_of");
    assert_eq!(pick(&r[0], "base offset field element"), "s 0x6 small.n 3");
    let o = e.run("xref to small.n");
    assert!(o.out.contains(r#""element":3"#), "{o:?}");
    has(
        &o.err,
        &[
            "1 of these is not at the pointer but `element`s away",
            "the member isn't n",
        ],
    );
}

#[test]
fn mba_made_plain() {
    let e = Env::new(&["mba"]);
    e.obj("open mba");
    let ret = |cmd: &str| -> String {
        let c = e.ok(cmd);
        c.lines()
            .find(|l| l.contains("return "))
            .unwrap_or_else(|| panic!("no return in:\n{c}"))
            .trim()
            .to_string()
    };
    // Hex-Rays alone, then with gooMBA, then alone again: --mba's C isn't kept
    assert_eq!(ret("dec add"), "return (a2 ^ a1) + 2 * (a2 & a1);");
    assert_eq!(ret("dec add --mba"), "return a1 + a2;");
    assert_eq!(ret("dec add"), "return (a2 ^ a1) + 2 * (a2 & a1);");
    assert_eq!(ret("dec or_ --mba"), "return a1 | a2;");
    // 39 * (x | ~x) + 39 is 0 modulo 2^32
    assert_eq!(ret("dec poly --mba"), "return a1 + 7 + a2 + (a1 & a2);");
    e.fails("fn mem poly --mba --depth 1", 2, &["cannot be used with"]);
}
