//! Firmware: fold rules, accesses through globals, tables, switches, chained fixups.

use super::*;

#[test]
fn firmware_paths() {
    let e = Env::new(&["paths"]);
    e.obj("open paths");
    let ws = e.work().join(".rda.toml");
    let mut toml = std::fs::read_to_string(&ws).unwrap();
    toml.push_str(
        r#"
# the inlined lock, as clang -O1 leaves it
[[fold]]
name = "lock"
match = """
$v = $l & 3;
$e = $v;
atomic_compare_exchange_strong_explicit($_, $_, $v | cur_thread, memory_order_relaxed, memory_order_relaxed);
if ( $e != $v )
  lock_slow();
"""
replace = "lock(&$l);"

[[fold]]
name = "elsewhere"
match = "snap_mode += $_;"
replace = ""
db = "other*"
"#,
    );
    std::fs::write(&ws, toml).unwrap();
    // rda's own writes to the file leave the rest as it was
    e.ok("use paths");
    has(
        &e.file(".rda.toml"),
        &[
            "# the inlined lock, as clang -O1 leaves it\n[[fold]]",
            "match = \"\"\"\n$v = $l & 3;\n",
        ],
    );

    // a fold rule: the inlined lock is one line, numbered as its first; the
    // second lock has a statement inside it and stays; a rule for other
    // databases does nothing here
    let c = e.ok("dec work");
    assert!(
        c.lines()
            .next()
            .unwrap()
            .ends_with("(folded: 1 lock; --raw shows every line)"),
        "{c}"
    );
    assert_eq!(
        (
            c.matches("lock(&g_lock);").count(),
            c.matches("lock_slow();").count()
        ),
        (1, 1),
        "{c}"
    );
    has(&c, &["snap_mode += a1;"]);
    let all = e.ok("dec work --raw");
    assert!(
        all.lines().next().unwrap().ends_with("fffffc0000010070")
            && all.matches("lock_slow();").count() == 2,
        "{all}"
    );
    // --grep reads the folded lines too; --at in the fold marks it
    let g: Vec<String> = e
        .ok("dec work --grep lock_slow")
        .lines()
        .skip(1)
        .map(String::from)
        .collect();
    assert!(
        g.len() == 2 && g[0].trim_start().starts_with("8 ") && g[0].contains("lock(&g_lock);"),
        "{g:?}"
    );
    let at = e.ok("dec work --at fffffc00000100a4 -C 0");
    assert_eq!(at.lines().nth(1), Some(">   8    lock(&g_lock);"), "{at}");
    let w = e.obj("dec work");
    assert!(
        w[0]["folded"] == json!({"lock": 1}) && w[0].get("lines").is_none(),
        "{w}"
    );
    // one file per function, folded as dec prints them
    has(
        &e.ok("dec snapshot work --out c/"),
        &["wrote c/ (2 functions"],
    );
    assert!(
        e.file("c/work.c")
            .starts_with("// work @ fffffc0000010070 (folded: 1 lock")
    );
    assert!(e.work().join("c/snapshot.c").exists());

    // an ELF that declares its memory: nothing to map
    assert!(e.obj("info")["recovered"].get("bss_bytes").is_none());

    // the global a load's value is copied to, directly or through a local
    let refs = "fn mem snapshot -f 'base = g_cfg AND to' --fields to,offset";
    let r = e.rows(refs);
    assert_eq!(
        col(&r, "offset to"),
        ["0x7ac snap_limit", "0x9b4 snap_mode", "0x7a8 snap_rate"]
    );
    // named by their offsets in one batch, and taken back with one undo
    let script: String = e
        .ok(&format!("{refs} -o tsv"))
        .lines()
        .skip(1)
        .map(|l| {
            let (to, off) = l.split_once('\t').unwrap();
            format!("sym rename {to} cfg_{}\n", &off[2..])
        })
        .collect();
    assert_eq!(e.input("batch", &script).code, 0);
    assert_eq!(e.rows("sym ls cfg_").len(), 3);
    assert_eq!(
        e.obj("undo -n 3")["undone"].as_array().map(Vec::len),
        Some(3)
    );
    assert_eq!(e.rows("sym ls snap_").len(), 3);

    // arm64's adrp + ldr/str: one reference, the access; the lock's
    // address, which IDA leaves an offset, written by the CASes through it
    assert_eq!(
        col(&e.rows("xref to snap_rate"), "loc kind"),
        ["snapshot+0x1c write"]
    );
    assert_eq!(
        col(&e.rows("xref to g_lock"), "loc kind"),
        [
            "work+0xc offset",
            "work+0x14 read",
            "work+0x34 write",
            "work+0x48 read",
            "work+0x68 write"
        ]
    );

    // memory through a global pointer, as dec prints it: casts, decimal or
    // hex, through two pointers, the access a read or a write
    let x = e.rows("xref to '*(g_cfg + 0x7a8)'");
    assert_eq!(
        col(&x, "loc kind size"),
        ["snapshot+0x1c read 4", "rate+0x8 read 4"]
    );
    let x = e.rows("xref to '*(g_cfg + 0x7a8)' -f 'function ~ rate'");
    assert_eq!(col(&x, "loc"), ["rate+0x8"]);
    for t in [
        "*(*(g_dev + 0x10) + 4)",
        "*(unsigned int *)(*(_QWORD *)(g_dev + 16) + 4LL)",
    ] {
        let x = e.rows(&["xref", "to", t]);
        assert_eq!(
            col(&x, "loc kind"),
            ["frame_interval+0xc read", "set_interval+0xc write"],
            "{t}"
        );
    }
    e.fails("xref to '*(g_cfg +'", 2, &["*(BASE + OFFSET)"]);
    e.fails("find calls '*(g_cfg + 0x7a8)'", 2, &["not called"]);
}

#[test]
fn firmware_tables() {
    let e = Env::new(&["paths"]);
    e.obj("open paths");

    // addresses the code computes, in a table of 0x168-byte records typed
    // as a firmware's: element 1's qword at +0x10 as each function reaches
    // it, `k` the index: the reset's memset (a tail call), a read, an
    // LDSET, an STP covering it; IDA's own reference once; a table of
    // qwords below, another symbol's, reaching it at index 247: left out,
    // listed with --all
    e.ok("type apply g_engines '__int64[135]'");
    let o = e.run("xref to g_engines+0x178");
    let x = jsonl(&o.out);
    assert_eq!(
        col(&x, "loc kind size k call"),
        [
            "engines_reset+0x10 write 1080 - memset",
            "engine_busy+0x10 read 8 1 -",
            "engine_claim+0x14 write 8 1 -",
            "engine_pair+0x10 write 16 1 -",
            "engine1_busy+0x4 write - - -",
        ]
    );
    assert_eq!(x[1]["expr"], "g_engines+0x10+0x168*k");
    assert!(o.err.is_empty(), "{o:?}");
    assert_eq!(
        col(
            &e.rows("xref to g_engines+0x178 --all -f 'k > 64'"),
            "loc kind expr k"
        ),
        [
            "slot+0x8 read g_slots+0x8*k 247",
            "slot_set+0x8 write g_slots+0x8*k 247"
        ]
    );
    // marked as another object's index, which -f drops
    let o = e.run("xref to g_engines+0x178 --all");
    let x = jsonl(&o.out);
    assert_eq!(
        col(&x, "loc other")
            .into_iter()
            .filter(|r| r.ends_with("true"))
            .collect::<Vec<_>>(),
        ["slot+0x8 true", "slot_set+0x8 true"]
    );
    has(
        &o.err,
        &[
            "2 of the accesses reach g_engines+0x178 only by an index from another object (g_slots), \
           marked other: without --all they are left out, and -f 'NOT other' drops them",
        ],
    );
    assert_eq!(
        e.rows("xref to g_engines+0x178 --all -f 'NOT other'").len(),
        x.len() - 2
    );
    // within the table, past 64: in a note, the write first; an element
    // someone named is still the table's
    has(
        &e.run("xref to g_slots+0x320").err,
        &[
            "2 more accesses reach g_slots+0x320 only through an index over 64, 1 of them writes: \
             slot_set+0x8 (k=100), slot+0x8 (k=100); --all lists them",
        ],
    );
    e.ok("sym rename g_slots+0x320 slot_100");
    has(
        &e.run("xref to slot_100").err,
        &["2 more accesses reach slot_100 only through an index over 64"],
    );
    e.ok("undo");
    // an access inside a global, where IDA refers to g_word+4
    assert_eq!(
        col(&e.rows("xref to g_word"), "loc kind size"),
        ["word+0x4 read -", "set_word_hi+0x4 write 4"]
    );
    // a field of every element, as dec prints the table: k the element
    // where the code names one; a pointer walking the table; parts of it
    let f = e.rows("xref to 'g_engines[0x2D*$k + 1]'");
    assert_eq!(
        col(&f, "loc kind size k"),
        [
            "engines_reset+0x10 write 1080 0",
            "engines_idle+0x14 write 4 -",
            "engine_count+0x10 read 4 -",
            "engine_count+0x18 write 4 -",
            "engine_stop+0x10 read 2 -",
            "engine_stop+0x18 write 2 -",
        ]
    );
    let f = e.rows("xref to 'g_engines[0x2D*$k + 2]' -f 'kind = write'");
    assert_eq!(
        col(&f, "loc k"),
        [
            "engines_reset+0x10 0",
            "engine_claim+0x14 -",
            "engine_pair+0x10 -",
            "engine1_busy+0x4 1"
        ]
    );
    // past 64, an index into the array holding the target is a row
    e.ok("type apply g_slots '__int64[200]'");
    assert_eq!(
        col(&e.rows("xref to g_slots+0x320"), "loc k"),
        ["slot+0x8 100", "slot_set+0x8 100"]
    );
    // an index taking an access out of an array someone typed is another
    // object's: in a note, the write first, listed with --all (the table
    // typed shorter than it is)
    e.ok("type apply g_slots '__int64[100]'");
    let o = e.run("xref to g_slots+0x400");
    assert!(o.out.trim().is_empty(), "{o:?}");
    has(
        &o.err,
        &[
            "2 more accesses reach g_slots+0x400 only past the end of the type applied to g_slots \
             (__int64[100]), 1 of them writes: slot_set+0x8 (k=128), slot+0x8 (k=128); --all lists them",
        ],
    );
    assert!(!o.err.contains("index over 64"), "{}", o.err);
    e.ok("type apply g_slots '__int64[200]'");
    // four modes, then a word: an index into the modes never reaches the
    // word, another symbol (--all lists it)
    let o = e.run("xref to g_mode_word");
    assert_eq!(col(&jsonl(&o.out), "loc kind"), ["set_mode_word+0x4 write"]);
    assert!(o.err.is_empty(), "{o:?}");
    assert_eq!(
        col(&e.rows("xref to g_mode_word --all"), "loc k"),
        [
            "slot+0x8 339",
            "slot_set+0x8 339",
            "mode+0x8 4",
            "set_mode_word+0x4 -"
        ]
    );
    assert_eq!(col(&e.rows("xref to g_modes+8"), "loc k"), ["mode+0x8 2"]);
    // a string is no table's element: an index into one reaches its own
    // letters, never the next string (--all lists it)
    assert_eq!(
        col(&e.rows("xref to aPowerGate+3"), "loc k"),
        ["letter+0x8 3"]
    );
    assert_eq!(col(&e.rows(r#"xref to '"pin"'"#), "loc"), ["pin"]);
    assert_eq!(
        col(&e.rows(r#"xref to '"pin"' --all"#), "loc k"),
        ["letter+0x8 11", "pin -"]
    );
    // an offset from any pointer: one loaded, an argument, a call's result,
    // one of two (CSEL); a pair after an ADD covering it, a walk from it, a
    // memset from it; an array reaching it only through an index, and a
    // memset from a field below (any structure's), in notes; not a word
    // beside it
    let o = e.run("xref to '*($p + 0x280)'");
    assert_eq!(
        col(&jsonl(&o.out), "loc kind size expr base"),
        [
            "ctx_set+0x8 write 8 X8+0x280 loaded at ctx_set+0x4",
            "ctx_get read 8 X0+0x280 on entry",
            "ctx_pair+0x4 write 16 X0+0x278 on entry",
            "ctx_clear+0x10 write 8 X0+0x280+0x8*k on entry",
            "ctx_init+0x10 write 8 X0+0x280 returned at ctx_init+0x8",
            "ctx_either+0x10 read 8 p+0x280 from more than one place",
            "ctx_zero+0xc write 8 X0+0x280 on entry",
        ]
    );
    has(
        &o.err,
        &[
            "1 more access reaches *($p + 0x280) only through an index (an array in a structure, most likely), \
             a write: memset+0xc (k=640); --all lists it",
            "1 more access reaches *($p + 0x280) only inside what a memset, bzero, memcpy or memmove from a \
             lower offset covers (any structure's), a write: ctx_wipe+0xc (memset X0+0x200, 256 bytes); \
             --all lists it",
        ],
    );
    assert_eq!(
        e.ok("xref to '*($p + 0x280)' --all -f 'kind = write' --count")
            .trim(),
        "7"
    );
    // what a write stores, where the instruction before it set it
    assert_eq!(
        col(
            &e.rows("xref to '*($p + 0x280)' -f 'kind = write AND value EXISTS'"),
            "loc value"
        ),
        ["ctx_clear+0x10 0", "ctx_init+0x10 0x1"]
    );
    e.fails(
        "xref to '*(*($p + 0x10) + 0x280)'",
        2,
        &["`$p` takes one offset"],
    );
    e.fails(
        "xref to '*($p + 0x8*$k)'",
        2,
        &["`$p` takes one offset", "--all"],
    );
    e.fails("xref to '*(g_ctx + $p)'", 2, &["`$p` is any pointer"]);
    // a slice out of time before it reads a function reads one all the
    // same (finding a kernelcache's functions may take a slice): one a
    // slice, to the end
    let sliced = "import importlib
m = lambda n: importlib.import_module(rda.__name__ + '.' + n)
a, c = m('addrs'), m('ctx').current()
a._cache.update(rev=None)
c.slice = 0
n, k = len(m('names').functions()), 0
while isinstance(a.through(0x280, 8, {}), dict) and k <= n:
    k += 1
(n > 10, n - k)";
    assert_eq!(e.ok(&["py", sliced]).trim(), "[true,1]");
    e.fails(
        "xref to '*(g_cfg + 0x10*$k)'",
        2,
        &["not one a pointer leads to"],
    );
    e.fails("xref to 'g_engines[$k + $j]'", 2, &["one `$` index"]);
}

#[test]
fn firmware_c_text() {
    let e = Env::new(&["paths"]);
    e.obj("open paths");
    e.ok("type apply g_engines '__int64[135]'"); // the table firmware_tables reads

    // the C's stores to a part of a qword, and its ++
    let r = e.rows("fn mem engine_count engine_stop -f 'kind = store'");
    assert_eq!(
        col(&r, "function value use"),
        [
            "engine_count ++ ++HIDWORD(g_engines[0x2D * result + 1])",
            "engine_stop &= ~4u LOWORD(g_engines[0x2D * result + 1]) &= ~4u"
        ]
    );

    // text in every function's C, or a regular expression (--regex)
    let c = e.rows("find c 'g_cfg + 0x7A'");
    assert_eq!(col(&c, "function"), ["snapshot", "snapshot", "rate"]);
    assert_eq!(e.rows(r"find c --regex 'g_cfg \+ 0x7A'"), c);
    has(
        &e.run(r"find c 'g_cfg \+ 0x7A'").err,
        &["PATTERN is text; a regular expression is --regex"],
    );
    assert!(
        c.iter()
            .all(|r| r["address"].is_string() && r["text"].is_string()),
        "{c:?}"
    );
    assert_eq!(
        e.ok("find c lock_slow -f 'function ~ wor' --count").trim(),
        "2"
    );
    e.fails("find c --regex '('", 2, &["bad regex"]);
    // a search stopped part way (here after one function a slice) keeps
    // what it decompiled: another meanwhile, as a background build's or
    // another client's, goes on from there
    assert_eq!(
        e.ok(r#"py 'T, C = rda.ctext, rda.ctx.Call; o = C.over; C.over = lambda self: True; rda.hooks._rev["c"] += 1; T.find_c({"pattern": "x"}); a = len(T._cache["lines"]); T.find_c({"pattern": "y"}); b = len(T._cache["lines"]); C.over = o; [a, b]'"#)
            .trim(),
        "[1,2]"
    );
    // a byte offset from a pointer, which the C may scale: the instructions'
    // accesses at it instead
    has(
        &e.run("find c '+ 0x280)' -f 'function ~ ctx_get'").err,
        &[
            "the C may print +0x280 scaled (`+ 0xA0` through a _DWORD *, `+ 0x50` through a _QWORD *) \
           or as a field's name: `rda xref to '*($p + 0x280)'` lists every access at it",
        ],
    );
    let number = "`rda find const 0x7a9` finds the number, `rda xref to '*($p + 0x7a9)'` each";
    has(
        &e.run("find c 0x7A9 -f 'function ~ ctx_get'").err,
        &[number],
    );
    has(
        &e.run("find c '0x7A9) = ' -f 'function ~ ctx_get'").err,
        &[number],
    );
    has(
        &e.run("find c 'g_cfg + 0x7A8)'").err,
        &["`rda xref to '*(g_cfg + 0x7a8)'`"],
    );

    // a variable loaded PC-relative: by its name, not the value in the
    // image IDA prints (`=5`), in dis and in find insn's text
    has(&e.ok("dis read_lit -n 1"), &["LDR     X0, g_lit"]);
    assert_eq!(
        col(&e.rows("find insn 'LDR X0, g_lit'"), "loc"),
        ["read_lit"]
    );

    // a name or address without the high bits: read, with a note; a write
    // wants the whole address
    let o = e.run("dis 0x10034");
    assert!(
        o.code == 0 && o.err.contains("took fffffc0000010034 (frame_interval)"),
        "{o:?}"
    );
    assert!(
        e.ok("dec sub_10034")
            .starts_with("// frame_interval @ fffffc0000010034")
    );
    e.fails(
        "sym rename 0x10034 foo",
        1,
        &["did you mean fffffc0000010034"],
    );
    // a shell's $((…)): past 2^63 a negative number, the address itself;
    // decimal digits, which rda reads as hex, a note naming the address
    // they are
    has(&e.ok("dis -4398046445516 -n 1"), &["fffffc0000010034"]);
    has(
        &e.ok("mem read -4398046445516 8 --as u32"),
        &["fffffc0000010034"],
    );
    let o = e.run("dis 18446739675663106100");
    assert_ne!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &[
            "[rda] 18446739675663106100 read as hex, as rda reads bare digits, is not in the database; \
           as a decimal number it is fffffc0000010034 (frame_interval); a shell's $((…)) prints decimal: \
           write fffffc0000010034, or let rda add",
        ],
    );

    // a string by its text
    assert!(col(&e.rows(r#"xref to '"power-gate"'"#), "loc").contains(&"name+0x4".into()));
    e.fails(r#"xref to '"power"'"#, 1, &["rda str ls power"]);

    // C Hex-Rays cached at other settings (an older rda's) is made again: a
    // call and its arguments on one line, past IDA's 120 columns
    e.ok(r#"py "import ida_hexrays; ida_hexrays.change_hexrays_config('RIGHT_MARGIN = 80'); ida_hexrays.clear_cached_cfuncs(); ida_hexrays.decompile(0xfffffc0000010070); rda.decomp._ready.clear(); 1""#);
    assert!(e.ok("dec work --raw").lines().any(|l| l.len() > 120));
}

#[test]
fn firmware_switches() {
    let e = Env::new(&["switch"]);
    e.obj("open switch");

    // a switch's case values as the C compares them: dispatch's base, added
    // from a register before its jump table (IDA's cases are 0 to 9), put
    // back; small's 3 is the default's entry, no case
    let case = |v: &str| {
        let a = format!("-d switch find const {v} -f 'kind = case'");
        col(&e.rows(a.as_str()), "loc to")
    };
    assert_eq!(case("0x41313235"), ["dispatch+0x28 dispatch+0x64"]);
    assert_eq!(case("5"), ["small+0x20 small+0x6c"]);
    assert!(case("3").is_empty());
    has(
        &e.ok("-d switch dec --at dispatch+0x64"),
        &["case 0x41313235:"],
    );

    // one case of a switch: 0x41, which the C prints as 'A', marked, its
    // lines to the next case after its switch's line, then the label its
    // gotos go to (inside another case); 65 is the same case
    let marked = |t: &str| -> Vec<String> {
        t.lines()
            .filter(|l| l.starts_with('>'))
            .map(|l| l.trim_start_matches(|c: char| c == '>' || c == ' ' || c.is_ascii_digit()))
            .map(str::to_string)
            .collect()
    };
    let a = e.ok("-d switch dec command --case 0x41");
    assert_eq!(marked(&a), ["case 'A':"], "{a}");
    has(
        &a,
        &["switch ( a1 )", "goto LABEL_31;", "LABEL_31:", "log_err("],
    );
    assert!(a.find("case 'A':") < a.find("LABEL_31:"), "{a}");
    assert!(!a.contains("case 'B':"), "the next case ends it:\n{a}");
    assert_eq!(e.ok("-d switch dec command --case 65"), a);
    // a label inside the case is shown once, where it is
    let d = e.ok("-d switch dec command --case 0x44");
    assert_eq!(d.matches("LABEL_31:").count(), 1, "{d}");
    // each switch's default; a value no case has says which cases there are
    assert_eq!(
        marked(&e.ok("-d switch dec command --case default")).len(),
        2
    );
    let r = e.run("-d switch dec command --case 0x40");
    assert_eq!(r.code, 0, "{r:?}");
    has(
        &r.err,
        &["no case 0x40 in command's C: its switches' cases are 0x3c, 0x3d"],
    );
    e.fails("-d switch dec command --case 1 --grep x", 2, &["--grep"]);
}

#[test]
fn firmware_image() {
    // alone, Hex-Rays takes a read-only value for a constant and leaves out
    // the code it decides is unreachable: dec says so, and what it took
    let e = Env::new(&["firmware"]);
    e.obj("open firmware --no-recover");
    let r = e.run("dec _check");
    has(
        &r.err,
        &[
            "8 instructions of _check aren't in its C (00000064): Hex-Rays found them unreachable, \
           taking _boot_mode (read-only, 0xffffffff) for a constant; `rda dis 00000064` reads them",
        ],
    );
    // the passes: a value the code writes is no constant (`rodata`), and a
    // firmware's pointers are chained fixups IDA's loader leaves as the
    // linker encoded them (`__TEXT,__chain_starts`): `fixups` writes each
    // target, an offset, so a slot leads to its method
    let o = e.obj("open --recover");
    assert_eq!(o["fixups"], 4);
    assert_eq!(e.obj("info")["recovered"]["volatile"], 1);
    let r = e.run("dec _check");
    has(&r.out, &["if ( v1 >= 0x40 )", "return v0 + 0x24;"]);
    assert!(r.err.is_empty(), "{r:?}");
    assert_eq!(
        col(&e.rows("mem read _table --as ptr -n 4"), "target"),
        ["_method0", "_method1", "sub_2C", "_msg"]
    );
    // the method no symbol names: only its slot leads to it
    assert_eq!(
        col(&e.rows("xref to sub_2C"), "from kind"),
        ["00004010 offset"]
    );
    // the linker's word is the original byte value, as `patch` keeps one
    assert_eq!(
        e.ok("py 'hex(ida_bytes.get_original_qword(0x4008))'")
            .trim(),
        "0x80113c4d00000024"
    );
    // no branch leaves the image: no EXTERN_CALLS
    assert!(e.rows("mem map -f 'name = EXTERN_CALLS'").is_empty());
}

#[test]
fn firmware_wrapped_addresses() {
    // a raw image in an ELF: no segment maps the BSS past it, and IDA has
    // read the code's references to it all the same
    let e = Env::new(&["wrapped"]);
    e.obj("open wrapped --no-recover");
    let flag = [
        "read_flag+0x4 read",
        "set_flag+0x8 write",
        "flag_addr+0x4 offset",
    ];
    let o = e.run("xref to 0x400076C9");
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(col(&jsonl(&o.out), "loc kind"), flag, "{o:?}");
    has(
        &o.err,
        &["400076c9 is not in the database: these are the references IDA read from the code"],
    );
    // nothing refers to it: not in the database, as before
    e.fails(
        "xref to 0x50000000",
        1,
        &["50000000 is not in the database"],
    );
    // the same instructions by value: built in two halves, no operand holds it
    let c = e.rows("find const 0x400076C9");
    assert_eq!(
        col(&c, "loc kind"),
        [
            "read_flag+0x4 address",
            "set_flag+0x8 address",
            "flag_addr+0x4 address"
        ]
    );
    assert_eq!(
        col(
            &e.rows("find const 0x400076C9 -f 'function ~ set_flag'"),
            "loc"
        ),
        ["set_flag+0x8"]
    );
    assert!(e.rows("find const 0x400076C9 -f 'kind = data'").is_empty());

    // code no function holds: dec names the command that makes it one,
    // from the start of its run, whichever instruction it was asked for
    e.ok("fn rm 0x40004008");
    for at in ["0x40004008", "0x40004010"] {
        let o = e.run(&["dec", at]);
        has(
            &format!("{}{}", o.out, o.err),
            &["it is code no function holds: `rda fn create 40004008` makes one"],
        );
    }
    e.ok("fn create 40004008");
    has(&e.ok("dec 0x40004010"), &["return 7"]);
    // what isn't code has no such tip
    let o = e.run("dec 0x40000000");
    has(
        &format!("{}{}", o.out, o.err),
        &["`rda addr 0x40000000` says what is there"],
    );
}

#[test]
fn firmware_wrapped_bss_declared() {
    // a file that declares its BSS keeps what it declared, whatever its
    // code reaches past it
    let e = Env::new(&["wrapped"]);
    e.obj("open wrapped --no-recover");
    e.ok(r#"py "import ida_segment as S; s = S.segment_info_t(); s.start_ea, s.end_ea = 0x40005000, 0x40006000; s.set_name('.bss'); s.set_sclass('BSS'); s.set_type(S.SEG_BSS); s.set_bitness(2); S.add_segment_ex(s, S.ADDSEG_NOSREG | S.ADDSEG_QUIET)""#);
    e.obj("open --recover");
    assert_eq!(
        col(&e.rows("mem map"), "name"),
        ["LOAD", ".text", ".prgend", "abs", ".bss"]
    );
}

#[test]
fn firmware_wrapped_bss() {
    // the file declares no memory past the image: the `bss` pass maps what
    // the functions' ADRPs reach, and IDA's `abs` segment, in its way, goes
    let e = Env::new(&["wrapped"]);
    let o = e.obj("open wrapped");
    assert_eq!(o["bss_bytes"], 81688);
    let map = e.rows("mem map");
    assert_eq!(col(&map, "name"), ["LOAD", ".text", ".bss"]);
    assert_eq!(
        (&map[2]["start"], &map[2]["end"], &map[2]["perms"]),
        (&json!("400040e8"), &json!("40017fff"), &json!("rw-"))
    );
    // the flag is a global now: its references, its name in the C, no note
    let o = e.run("xref to 0x400076C9");
    assert_eq!(
        col(&jsonl(&o.out), "loc kind"),
        [
            "read_flag+0x4 read",
            "set_flag+0x8 write",
            "flag_addr offset"
        ]
    );
    assert!(o.err.is_empty(), "{o:?}");
    assert_eq!(
        col(&e.rows("find const 0x400076C9"), "loc kind"),
        [
            "read_flag+0x4 address",
            "set_flag+0x8 address",
            "flag_addr operand"
        ]
    );
    has(&e.ok("dec read_flag"), &["byte_400076C9"]);
    // the global IDA's `abs` segment lay on
    let c = e.ok("dec read_low");
    has(&c, &["byte_400040F2"]);
    assert!(!c.contains("binary_image_bin_size"), "{c}");
    assert!(e.rows("sym ls _binary_image_bin_size").is_empty());
    // a register 64 MB on is no part of it
    has(
        &e.run("xref to 0x44004044").err,
        &["44004044 is not in the database: these are the references"],
    );
    // once: a second run finds nothing more to map
    e.obj("open --recover");
    assert_eq!(e.rows("mem map").len(), 3);

    // code no function holds that opens with PACIBSP is a function, though
    // nothing names it; not where a person removed one
    let left_out =
        "rda.annot.before_passes(); ida_funcs.del_func(0x40004008); rda.annot.settle(); 1";
    e.ok(&["py", left_out]);
    assert!(
        e.rows("fn ls --start 0x40004008 --end 0x40004013")
            .is_empty()
    );
    e.obj("open --recover");
    assert_eq!(e.obj("info")["recovered"]["functions_at_prologues"], 1);
    assert_eq!(e.obj("fn get 0x40004008")["size"], 12);
    e.ok("fn rm 0x40004008");
    e.obj("open --recover");
    assert_eq!(e.run("fn get 0x40004008").code, 1);
}

#[test]
fn bit_fields_in_either_byte_order() {
    // the first field is in the lowest bits, on a big-endian machine in the
    // highest: {-3, 0x123, 1, 0x4567} as each compiler lays it out
    let e = Env::new(&["offsets_mips.o", "offsets_i386.o"]);
    let of = "'struct { int a : 4; unsigned b : 12; _Bool c : 1; unsigned d : 15; }'";
    for (file, bytes) in [
        ("offsets_mips.o", "d1 23 c5 67"),
        ("offsets_i386.o", "3d 12 cf 8a"),
    ] {
        e.obj(&format!("open {file}"));
        e.ok(&format!("-d {file} patch bytes .text '{bytes}'"));
        let rows = e.rows(&format!("-d {file} mem read .text --as {of}"));
        assert_eq!(
            col(&rows, "field value"),
            ["a -0x3", "b 0x123", "c 0x1", "d 0x4567"],
            "{file}"
        );
    }
    let rows = e.rows(&format!("-d offsets_mips.o mem read .text --as {of}"));
    assert_eq!(pick(&rows[1], "type"), "unsigned __int32 : 12");
}
