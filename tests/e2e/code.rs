//! Strings, relocations, patches in assembly, and searches of the C.

use super::*;

#[test]
fn arm64_object() {
    let e = Env::new(&["pac.o"]);
    e.obj("open pac.o");
    let f = e.rows("fn ls");
    let n = col(&f, "name");
    for want in ["Base::stop", "Dev::boot", "Chan::submit", "put_magic"] {
        assert!(n.iter().any(|x| x == want), "{want}: {n:?}");
    }
    // fn ls leaves mangled names and signatures out; --fields shows them, a
    // filter sees them anyway
    let dev = f.iter().find(|r| r["name"] == "Dev::boot").unwrap();
    assert_eq!(pick(dev, "mangled signature"), "- -");
    let dev = e.rows("fn ls -f 'mangled = _ZN3Dev4bootEv' --fields name,mangled,signature");
    assert_eq!(pick(&dev[0], "name mangled"), "Dev::boot _ZN3Dev4bootEv");
    has(dev[0]["signature"].as_str().unwrap(), &["Dev *this"]);
    // qualified and mangled names both resolve
    assert_eq!(e.obj("fn get _ZN3Dev4bootEv")["name"], "Dev::boot");
    // a 64-bit constant built by movz/movk shows whole (IDA's macro)
    let d = e.ok("dis put_magic");
    assert!(
        d.lines().any(|l| l.contains("MOV") && l.contains("#0x")),
        "{d}"
    );
    // a vtable slot by its class, with its number as `class slots` and calls
    // give it: Dev::vtable+0x10 holds Dev::stop
    let slot = &e.rows("addr Dev::vtable+0x10")[0];
    assert_eq!(
        pick(slot, "loc vtable slot"),
        "Dev::vtable+0x10 Dev::vtable 0x0"
    );
    // fn mem: the virtual call's two loads, through the vtable pointer,
    // both into the call
    let r = e.rows("fn mem call_boot");
    assert_eq!(col(&r, "expr kind size"), ["a1 load 8", "*(a1)+0x8 load 8"]);
    assert!(
        r.iter()
            .all(|x| x["use"].as_str().is_some_and(|u| u.ends_with("(a1)"))),
        "{r:?}"
    );
    // a prototype its mangled name contradicts is refused
    e.fails(
        "type apply Dev::boot 'int (void *this, int a)'",
        2,
        &["takes 0 parameters besides this"],
    );
    // its reference names the vtable and the slot
    let x = e.rows("xref to Dev::stop");
    assert!(
        x.iter()
            .any(|r| pick(r, "vtable slot") == "Dev::vtable 0x0"),
        "{x:?}"
    );
}

/// What other tools came up empty on: callers found by x86 instruction
/// ids, strings searched in 8 bits only.
#[test]
fn aarch64_calls_and_wide_strings() {
    let e = Env::new(&["wide"]);
    e.obj("open wide");
    // calls on AArch64: BL, a tail call's B, a BLR through a pointer IDA
    // resolved
    assert_eq!(
        col(&e.rows("cg callers leaf"), "name"),
        ["twice", "tail", "indirect"]
    );
    assert_eq!(
        col(&e.rows("cg callees start"), "name"),
        ["use_strings", "twice", "tail", "indirect"]
    );
    assert_eq!(
        col(&e.rows("find calls leaf"), "loc kind"),
        [
            "twice+0x10 call",
            "twice+0x1c call",
            "tail+0x8 jump",
            "indirect+0x10 call"
        ]
    );
    // strings in UTF-16 and UTF-32 (the one-character UTF-16 strings IDA
    // made of UTF-32 text one string again: the `strings` pass), listed
    // and found in any case, with what refers to them
    let s = e.rows("str ls --refs");
    assert_eq!(
        col(&s, "value encoding"),
        [
            "lone-utf16-unreferenced utf-16",
            "wide-utf16-marker utf-16",
            "wide-utf32-marker utf-32",
            "narrow-ascii-marker -"
        ]
    );
    assert_eq!(pick(&s[2], "size refs"), r#"72 ["use_strings+0x10"]"#);
    assert_eq!(
        col(&e.rows("find str WIDE-UTF32"), "value encoding"),
        ["wide-utf32-marker utf-32"]
    );
    assert_eq!(
        col(&e.rows("find str utf16-"), "value"),
        ["lone-utf16-unreferenced", "wide-utf16-marker"]
    );
    // a wide string IDA defines no string for is found in memory
    let lone = s[0]["address"].as_str().unwrap();
    e.ok(&format!("py 'ida_bytes.del_items(0x{lone}, 0, 48)'"));
    assert_eq!(
        col(
            &e.rows("find str LONE-utf16"),
            "value encoding undefined size"
        ),
        ["lone-utf16-unreferenced utf-16 true 46"]
    );
}

/// Rust's literals lie side by side with no NUL between them: each is its
/// own text, not all that follows it.
#[test]
fn a_string_ends_where_its_literal_does() {
    let e = Env::new(&["literals"]);
    e.ok("open literals");
    assert_eq!(
        col(&e.rows("str ls n"), "value size"),
        [
            "GNU 4",
            "rust_eh_personality 20",
            "north by northwest 18",
            "east of eden 12",
            "crimsonultramarinechartreusevermilionaquamarine 47",
            "transparent 11",
            "connection refused 18",
            "broken pipe 11"
        ]
    );
    let find = |t: &str| col(&e.rows(&["find", "str", t]), "value undefined");
    assert_eq!(find("EDEN"), ["east of eden -"]);
    // text across two of them
    assert_eq!(
        find("westsouth"),
        ["north by northwestsouth of the border true"]
    );
    // what refers to one, a call's argument, a `char *` in a structure
    assert_eq!(
        col(&e.rows("find calls emit --args"), "loc arg0 arg1")[3],
        r#"say+0x18 "broken pipe" 0xb"#
    );
    let slices = "mem read stru_2600 --as 'struct { char *text; u64 len; }' -n 3";
    assert_eq!(
        col(&e.rows(slices), "text len"),
        [
            "north by northwest 0x12",
            "south of the border 0x13",
            "east of eden 0xc"
        ]
    );
    // memory's text ends where the literals beside it start
    e.ok("py 'ida_bytes.del_items(0x3c2, 0, 19)'");
    assert_eq!(find("BORDER"), ["south of the border true"]);
}

#[test]
fn strings_listed_again_after_a_change() {
    let e = Env::new(&["literals"]);
    e.ok("open literals");
    let all = || col(&e.rows("str ls"), "address value");
    let was = all();
    let at = e.rows("str ls 'east of eden'")[0]["address"]
        .as_str()
        .unwrap()
        .to_owned();
    e.ok(&["patch", "bytes", &at, "57"]); // `W`
    assert_eq!(col(&e.rows("str ls 'of eden'"), "value"), ["Wast of eden"]);
    e.ok("undo");
    assert_eq!(all(), was);
    // the item undefined, and a string made of a part of it, by a script
    e.ok(&[
        "py",
        &format!("ida_bytes.del_items(0x{at}, 0, 12); ida_bytes.create_strlit(0x{at}, 4, 0)"),
    ]);
    assert_eq!(col(&e.rows("str ls east"), "value size"), ["east 4"]);
    // and within one, that lists them, changes bytes and lists them again
    let twice = format!(
        "f = lambda: [t for _, _, _, t in (x[:4] for s in rda.ida.segments() for x in rda.syms._strings_of(s)) if t == 'eest']\n\
         a = f(); ida_bytes.put_byte(0x{at} + 1, 0x65); [len(a), len(f())]"
    );
    assert_eq!(e.ok(&["py", &twice]).trim(), "[0,1]");
}

/// An address as rda prints it is that address, also where a symbol has it
/// for its name: a line of an export must not rename another function.
#[test]
fn a_symbol_named_like_an_address() {
    let e = Env::new(&["flash.bin"]);
    e.obj("open flash.bin --processor arm:ARMv7-M --base 0xc0000000");
    let rows = e.rows("fn ls");
    let (a, b) = (pick(&rows[0], "address"), pick(&rows[1], "address"));
    assert!(a.starts_with("c00000"), "{a}");
    e.ok(&["sym", "rename", &b, &a]);
    let o = e.run(&["fn", "get", &a, "--fields", "address", "-o", "ids"]);
    assert_eq!(o.out.trim(), a);
    let note = format!("took the address {a}, not the symbol of that name at {b}");
    has(&o.err, &[&note]);
    // as a name it is found by what isn't an address
    assert_eq!(pick(&e.rows(&["sym", "ls", &a])[0], "address"), b);
    e.ok(&["sym", "rename", &a, "first"]);
    assert_eq!(pick(&e.obj("fn get first"), "address"), a);
    e.ok("export --out notes.rda");
    e.ok("undo");
    e.ok("batch notes.rda");
    assert_eq!(pick(&e.obj("fn get first"), "address"), a);
    assert_eq!(pick(&e.obj(&["fn", "get", &b]), "name"), a);
}

/// flash.bin: an address from a literal pool, and what lies among the code
/// but isn't any, in an image of one segment.
#[test]
fn in_a_raw_image() {
    let e = Env::new(&["flash.bin"]);
    e.obj("open flash.bin --processor arm:ARMv7-M --base 0x8000000");
    let at = |ea: &str| col(&e.rows(&format!("xref to {ea}")), "from kind");
    assert_eq!(at("0x8000084"), ["08000048 read"]);
    assert_eq!(at("0x8000068"), ["08000056 read"]);
}

/// theirs.c, not linked: a loop loops, each of other files' variables has
/// its own uses, in the C too, and a function ends where its symbol does.
#[test]
fn what_a_linker_has_yet_to_do() {
    let objects = [
        "theirs_aarch64.o",
        "theirs_x86_64.o",
        "theirs_riscv64.o",
        "theirs_pic_riscv64.o",
    ];
    let e = Env::new(&objects);
    for object in objects {
        e.obj(&format!("open {object} --name {object}"));
        let users = |at: &str| {
            let mut by = loc_fns(&e.rows(&format!("-d {object} xref to {at}")));
            by.dedup();
            by
        };
        for (at, by) in [
            ("first+0x40", "both"),
            ("second", "one"),
            ("third", "in_third"),
            ("third+0x18", "in_third"),
            ("words+0xc", "fourth_word"),
            ("after", "set_after"),
            ("work", "total next tail"),
            ("give_up", "fails"),
        ] {
            assert_eq!(users(at).join(" "), by, "{object} {at}");
        }
        assert_eq!(users("third+0x20"), [""; 0], "{object}");
        let c = |f: &str| e.ok(&format!("-d {object} dec {f}"));
        assert!(c("in_third").contains("third"), "{object}");
        assert!(c("fourth_word").contains("words"), "{object}");
        let ours = c("in_ours");
        assert!(
            !ours.contains("(ours"),
            "{object}: a value read as an address\n{ours}"
        );
        let total = c("total");
        assert!(
            total.contains("work(") && total.contains("return"),
            "{total}"
        );
        assert!(!c("fails").contains("next"), "{object}: it runs on");
        for f in e.rows(&format!("-d {object} fn ls")) {
            assert!(!f["name"].as_str().unwrap().contains(".L"), "{object}: {f}");
        }
        e.ok(&format!("-d {object} fn get work"));
        e.ok(&format!("-d {object} open {object} --recover")); // again: nothing left to do
        assert_eq!(users("third+0x18"), ["in_third"], "{object} again");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// The `relocs` pass leaves a patched instruction as it is, in a database
/// from before there was the pass, and still does the rest.
#[test]
fn relocations_leave_a_patch() {
    let cases = [
        ("theirs_aarch64.o", "in_third", "1f2003d5"), // NOP for ADRP
        ("theirs_riscv64.o", "in_third", "13000000"),
        ("theirs_pic_riscv64.o", "in_third+0x4", "0335a500"), // another load
    ];
    let e = Env::new(&cases.map(|c| c.0));
    for (object, at, bytes) in cases {
        e.obj(&format!("open {object} --name {object} --no-recover"));
        e.obj(&format!("-d {object} patch bytes {at} {bytes}"));
        let listed = e.rows(&format!("-d {object} patch ls"));
        e.ok(&format!("-d {object} open {object} --recover"));
        assert_eq!(e.rows(&format!("-d {object} patch ls")), listed);
        let wrote = e.run(&format!("-d {object} patch export {object}.patched"));
        let over = "1 of the 1 patches (";
        has(&wrote.err, &[over, "lie over a relocation"]); // a linker writes there
        let now = e.ok(&format!("-d {object} dis {at} -n 1"));
        assert!(now.contains(bytes), "{object}\n{now}");
        let words = e.ok(&format!("-d {object} dec fourth_word"));
        assert!(words.contains("words"), "{object}\n{words}");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

/// `patch export` names the patches over a relocation: one IDA leaves out,
/// one a patch starts in the middle of; and no other.
#[test]
fn patches_over_relocations() {
    let cases = [
        ("theirs_x86_64.o", "one+0x5", "00", true), // in the field of its `mov`
        ("theirs_x86_64.o", "one", "90", false),    // its first byte
        ("theirs_riscv64.o", "0x4a", "0100", true), // c.nop for c.beqz
    ];
    let e = Env::new(&["theirs_x86_64.o", "theirs_riscv64.o"]);
    for (object, at, bytes, over) in cases {
        e.obj(&format!("open {object} --name {object}"));
        e.obj(&format!("-d {object} patch bytes {at} {bytes}"));
        let wrote = e.run(&format!("-d {object} patch export {object}.patched"));
        assert_eq!(wrote.err.contains("lie over"), over, "{at}: {wrote:?}");
        e.ok(&format!("-d {object} close --no-save"));
    }
}

#[test]
fn patch_asm() {
    // AArch64: a target named as `dis` prints it, IDA's @PAGE
    // and @PAGEOFF, pointer authentication; one write to undo
    let e = Env::new(&["tree.o", "hello", "btf_i386.o", "shapes", "driver.o"]);
    e.obj("open tree.o");
    let p = e.obj(
        "patch asm _enable 'PACIBSP; BL _rd; CBZ W0, _start\nADRP X8, #_start@PAGE; ADD X8, X8, #_reset@PAGEOFF; RETAB'",
    );
    assert_eq!(p["size"], 24);
    // IDA may show the pair as its ADRL macro
    has(
        p["code"].as_str().unwrap(),
        &["PACIBSP; BL _rd; CBZ W0, _start; ", "_reset", "; RETAB"],
    );
    assert_eq!(
        col(&e.rows("xref to _rd"), "loc kind")[0],
        "_enable+0x4 call"
    );
    e.ok("undo");
    has(&e.ok("dis _enable -n 1"), &["STP"]);
    // what it can't assemble, by the instruction
    for (code, says) in [
        (
            "NOP; BOGUS X0",
            "patch asm: `BOGUS X0`: unrecognized instruction mnemonic (llvm-mc",
        ),
        ("LDR X0, =0x10", "a literal pool needs room"),
        (
            "BL no_such_fn",
            "patch asm: `BL no_such_fn`: no address or name matches",
        ),
    ] {
        e.fails(&["patch", "asm", "_enable", code], 2, &[says]);
    }
    assert!(e.rows("patch ls").is_empty());
    // x86: an instruction left half written is NOPs
    e.obj("open hello");
    let p = e.obj("-d hello patch asm main+4 'xor eax, eax'");
    assert_eq!(pick(&p, "now padded"), "31c09090 2");
    has(
        &e.ok("-d hello dis main+4 -n 4"),
        &["xor     eax, eax", "nop", "mov     esi, 0x15"],
    );
    e.ok("-d hello undo");
    let asm = |alias: &str, at: &str, code: &str| {
        let p = e.obj(&["-d", alias, "patch", "asm", at, code]);
        e.ok(&["-d", alias, "undo"]);
        let now = p["now"].as_str().unwrap();
        let made = now.len() - 2 * usize::try_from(p["padded"].as_u64().unwrap_or(0)).unwrap();
        format!("{} {}", &now[..made], p["code"].as_str().unwrap())
    };
    for (code, bytes) in [
        ("mov rax, 1", "48c7c001000000"),
        (
            "mov r9, [r9+rcx*8+0x10]; push r12; retn",
            "4d8b4cc9104154c3",
        ),
        ("inc eax", "ffc0"),
        ("call compute; mov eax, [r9]", "e8c4ffffff418b01"),
        ("jmp short main", "ebfe"),
        ("lock cmpxchg [rdi], edx; rep movsb", "f00fb117f3a4"),
        ("hnt jz short main; ht jz short main", "2e74fd3e74fa"),
    ] {
        assert_eq!(asm("hello", "main", code), format!("{bytes} {code}"));
    }
    for (code, made) in [
        ("mov eax, 10h", "b810000000 mov eax, 0x10"),
        ("mov eax, 010", "b80a000000 mov eax, 0xa"), // no octal
        ("mov eax, -1", "b8ffffffff mov eax, 0xffffffff"),
        ("nop; jmp $", "90ebfe nop; jmp short loc_4011A2"),
        ("jmp $+010", "eb08 jmp short near ptr loc_4011A9+2"),
        ("pushf; bnd retn", "669cf2c3 pushf; bnd retn"),
        ("db 90h, 0c3h", "90c3 nop; retn"),
        // an address as rda prints it
        ("mov edi, 00401136", "bf36114000 mov edi, offset add"),
    ] {
        assert_eq!(asm("hello", "main", code), made);
    }
    for (code, says) in [
        ("jmp nowhere_fn", "no address or name matches 'nowhere_fn'"),
        (
            "mov eax, [00001136]",
            "00001136 looks like an address, and the database has none such",
        ),
        ("mov [rax], 1", "how wide is the memory? `dword ptr`"),
        ("bogus eax", "invalid instruction mnemonic 'bogus' (llvm-mc"),
    ] {
        let says = format!("patch asm: `{code}`: {says}");
        e.fails(&["-d", "hello", "patch", "asm", "main", code], 2, &[&says]);
    }
    // 32-bit code: `[eax+34h]` is no `[eax+4]`, `inc eax` one byte
    e.obj("open btf_i386.o");
    let code = "inc eax; mov eax, [eax+0x34]; push es; retn";
    assert_eq!(
        asm("btf_i386", "device_errors", code),
        format!("408b403406c3 {code}")
    );
    // what `dis` prints is what it takes: the same bytes again
    for (alias, of) in [("hello", "main"), ("btf_i386", "device_print")] {
        for r in e.rows(&format!("-d {alias} dis {of} -o jsonl")) {
            let ops: Vec<_> = r["operands"].as_array().unwrap().iter().collect();
            let ops: Vec<_> = ops.iter().map(|o| o.as_str().unwrap()).collect();
            let prefix = r["prefix"].as_str().unwrap_or("");
            let code = format!(
                "{prefix} {} {}",
                r["mnemonic"].as_str().unwrap(),
                ops.join(", ")
            );
            let now = asm(alias, r["address"].as_str().unwrap(), &code);
            assert_eq!(now.split(' ').next(), r["bytes"].as_str(), "{code}");
        }
    }
    // an object file has it where the linker writes it
    assert_eq!(
        asm("btf_i386.o", "080000c7", "mov ds:port, eax"),
        "a30c010008 mov ds:port, eax"
    );
    let moved = "mov ds:port, ecx"; // its address is a byte further on
    e.fails(
        &["-d", "btf_i386.o", "patch", "asm", "080000c7", moved],
        2,
        &["the linker writes an address at 080000c8"],
    );
    // what another file has: its stub here, or no address to write
    e.obj("open shapes");
    let throws = "call std::__throw_logic_error(char const*)";
    assert_eq!(
        asm("shapes", "0x233b", throws),
        format!("e890fdffff {throws}")
    );
    e.fails(
        &[
            "-d",
            "shapes",
            "patch",
            "asm",
            "main",
            "call __cxa_finalize",
        ],
        2,
        &[
            "__cxa_finalize is in another file, and this one has no stub of it",
            "its pointer is __cxa_finalize_ptr",
        ],
    );
    // this calls it through its pointer
    let start = "call __libc_start_main";
    e.fails(
        &["-d", "hello", "patch", "asm", "0040105f", start],
        2,
        &["this one has no stub of it"],
    );
    // a kext's calls of the kernel go to where that is
    e.obj("open driver.o");
    assert_eq!(
        asm("driver.o", "00000004", "BL ext_1000"),
        "ff030094 BL ext_1000"
    );
    // C++ names as `dis` has them
    let new = "call operator new(ulong)";
    assert_eq!(asm("shapes", "0x2426", new), format!("e8e5fcffff {new}"));
    let dispose = "call std::string::_M_dispose(void)";
    assert_eq!(
        asm("shapes", "0x227b", dispose),
        format!("e8d0feffff {dispose}")
    );
    // a name that is this one's whole, before one that is short for another's
    let (whole, short) = (
        "_ZN3Dev4initERKSs",
        "_ZN3Dev4initERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE",
    );
    e.ok(&["-d", "shapes", "sym", "rename", "0x2426", short]);
    e.ok(&["-d", "shapes", "sym", "rename", "0x227b", whole]);
    let at = e.rows("-d shapes addr 'Dev::init(std::string const&)'");
    assert_eq!(col(&at, "address"), ["0000227b"], "{at:?}");
    // 16-bit code, a DOS program: LLVM writes 32-bit instructions
    let mut dos = vec![0; 32];
    dos[..10].copy_from_slice(b"MZ\x2d\0\x01\0\0\0\x02\0");
    dos[12] = 0xff;
    dos.extend(b"\xb8\0\0\xe8\x04\0\xb4\x4c\xcd\x21\x33\xc0\xc3");
    std::fs::write(e.work().join("dos.exe"), dos).unwrap();
    e.obj("open dos.exe");
    e.fails("-d dos.exe patch asm start ret", 2, &["no 16-bit code"]);
}

#[test]
fn an_image_by_part_of_its_name_scopes_a_search() {
    // a cache's segments are `image:segment` (here, calls's .text named so):
    // -f 'image ~ X' reads only the images whose name has X, any case, as
    // `image = X` reads one; none: a note names the images there are
    let e = Env::new(&["calls"]);
    e.obj("open calls");
    e.ok(r#"py "import ida_segment; ida_segment.set_segm_name(ida_segment.get_segm_by_name('.text'), 'libRing:__TEXT.__text'); 1""#);
    let ring = e.rows("fn ls -f 'image = libRing'").len();
    assert!(ring > 2 && ring < e.rows("fn ls").len(), "{ring}");
    assert_eq!(e.rows("fn ls -f 'image ~ RING'").len(), ring);
    let r = e.rows("find c trace -f 'image ~ ring'");
    assert!(
        !r.is_empty() && r.iter().all(|r| r["image"] == "libRing"),
        "{r:?}"
    );
    // the C of libRing's functions alone was made
    let made = e.ok(r#"py 'T = rda.ctext._cache; len(T["lines"]) + len(T["failed"])'"#);
    assert_eq!(made.trim().parse::<usize>().unwrap(), ring);
    let o = e.run("find c trace -f 'image ~ zzz'");
    assert!(o.code == 0 && o.out.is_empty(), "{o:?}");
    has(
        &o.err,
        &["-f: no image here has 'zzz' in its name: libRing"],
    );
    has(
        &e.run("fn ls -f 'image = libX'").err,
        &["-f: no image here is 'libX': libRing"],
    );
    // a cache's database: find c searches the images it was opened for (the
    // CLI's `opened`), unless -f names one; nothing there: a note says how
    // to search them all. An image it has no segments of: all of them
    let find = |pattern: &str, opened: &str| {
        e.run(&[
            "py",
            &format!(
                r#"a = {{"pattern": "{pattern}", "opened": ["{opened}"], "limit": 0}}
r = rda.ctext.find_c(a)
while "continue" in r:
    r = rda.ctext.find_c({{**a, **r["continue"]}})
len(r["rows"])"#
            ),
        ])
    };
    let o = find("trace", "libRing");
    assert!(o.out.trim() != "0" && o.err.is_empty(), "{o:?}");
    has(
        &find("zzz", "libRing").err,
        &[
            "no line of the C of libRing's functions, the image this database was opened for: -f \"image ~ ''\" searches every image's",
        ],
    );
    let o = find("zzz", "libNone");
    assert!(o.err.is_empty(), "{o:?}");
}

#[test]
fn find_c_reads_the_likely_functions_first() {
    // out of its time it prints the matches it has, says how many functions
    // it read, and fails; the build goes on, and the whole answer follows
    let e = Env::new(&["masks.o", "hello"]);
    e.obj("open masks.o");
    let slow = r#"py 'T, C = rda.ctext, rda.ctx.Call
T.MANY = 3; T.whole = T.decomp.decompile, C.over
C.over = lambda self: True
T.decomp.decompile = lambda f, **k: (__import__("time").sleep(1), T.whole[0](f, **k))[1]'"#;
    let fast = "py 'T = rda.ctext; T.decomp.decompile, rda.ctx.Call.over = T.whole; T.MANY = 200'";
    // what goes on in the background would take turns with the next
    let end = |o: &Run| {
        let (_, pid) = o.err.split_once("in the background (pid ").unwrap();
        let pid = pid.split(|c: char| !c.is_ascii_digit()).next().unwrap();
        // SAFETY: the process this test's command just started.
        unsafe { libc::kill(pid.parse().unwrap(), libc::SIGTERM) };
    };
    e.ok(slow);
    let o = e.run(&["--timeout", "5", "find", "c", "+ 0x540) = "]);
    assert_eq!(o.code, 1, "{o:?}");
    assert_eq!(o.err.matches("read so far").count(), 1, "{o:?}");
    let rows = jsonl(&o.out);
    assert_eq!(col(&rows, "function"), ["far_down"], "{o:?}");
    has(
        &o.err,
        &[
            "these rows are from the ",
            " of 24 functions read so far, those that use 0x540 first",
            "`rda xref to '*($p + 0x540)'` lists every access at it",
            "error: find c ",
            "it goes on in the background",
        ],
    );
    end(&o);
    // none in those read: no "no results", which only the whole search says
    let o = e.run(&[
        "--timeout",
        "5",
        "-o",
        "compact",
        "find",
        "c",
        "no such text",
    ]);
    assert!(o.code == 1 && o.out.is_empty(), "{o:?}");
    has(&o.err, &["no match yet in the ", " functions read so far"]);
    end(&o);
    // once those likely to have it are read, waiting on is of no use: the
    // answer is theirs, and what finds the name without the C
    e.ok("py 'rda.ctext.FEW = 2'");
    let o = e.run(&["--timeout", "12", "find", "c", "&after"]);
    has(
        &o.err,
        &[
            "from the instructions, without the C: `rda xref to after` lists what uses it",
            "error: find c would take about ",
            " past its 12 s",
        ],
    );
    assert_eq!(o.err.matches("rda xref to after").count(), 1, "{o:?}");
    end(&o);
    e.ok("py 'rda.ctext.FEW = 20'");
    // a count of some of them would be a wrong answer
    // (with a filter rda applies itself, too)
    for count in ["", " -f 'line > 0'"] {
        let o = e.run(&*format!("--timeout 5 find c result --count{count}"));
        assert!(o.code == 1 && o.out.is_empty(), "{o:?}");
        assert!(!o.err.contains("read so far"), "{o:?}");
        end(&o);
    }
    // in a batch, under their own command's line
    let o = e.input(
        "batch - --keep-going",
        "info\n--timeout 5 find c '+ 0x540) = '\n",
    );
    let (_, after) = o.out.split_once("# --timeout 5 find c").unwrap();
    assert!(after.contains("far_down"), "{o:?}");
    assert!(!o.out.starts_with('{'), "{o:?}");
    e.ok(fast);
    assert_eq!(e.rows("find c '+ 0x540) = '"), rows);
    // the order alone changes: a sum, a wider access and a pointer's type
    // lead to the function too, and a name to those that refer to it
    let of = |pattern: &str, function: &str| {
        let o = e.ok(&*format!(
            "py 'T = rda.ctext; a = {{\"pattern\": \"{pattern}\", \"function\": \"{function}\"}}; s = set(T._scope(a)); r = T._likely(a, s)\nwhile r[0]: r = T._likely({{**a, \"ordering\": True}}, s)\nsorted(map(rda.names.qualified, r[1]))'"
        ));
        o.trim().to_string()
    };
    let first = |pattern: &str| of(pattern, "");
    assert_eq!(first("+ 0x540) = "), r#"["far_down"]"#);
    assert_eq!(first(r"\\+ 0x11540\\)"), r#"["far_up"]"#);
    assert_eq!(first("___chkstk_darwin("), r#"["by_probe"]"#);
    assert_eq!(first("v5 = v[0-9]"), "[]");
    // an import's callers, which call its stub
    e.obj("open hello");
    has(&e.ok(r#"-d hello py 'T = rda.ctext; a = {"pattern": "printf("}; s = set(T._scope(a)); [rda.names.qualified(f) for f in T._likely(a, s)[1]]'"#), &[r#""main""#]);
    // of the functions searched alone, and in no more than its time
    assert_eq!(of("+ 0x540) = ", "far_up"), "[]");
    assert_eq!(of("+ 0x540) = ", "far_d"), r#"["far_down"]"#);
    let late = r#"py 'T = rda.ctext; T.ORDER, was = -1, T.ORDER; T._first.clear()
a = {"pattern": "+ 0x540) = "}; r = T._likely(a, set(T._scope(a))); T.ORDER = was; r[0] is None'"#;
    assert_eq!(e.ok(late).trim(), "true");
}

#[test]
fn code_in_segments_ida_classes_as_data() {
    // a protector's: __CODE has no section, __JUMP's doesn't say it holds
    // instructions, and IDA decodes only what the entry reaches there
    let e = Env::new(&["moved"]);
    let o = e.obj("open moved");
    assert_eq!(o["segments_classed"], 2, "{o}");
    let fns = e.rows("fn ls");
    assert_eq!(
        col(&fns, "name"),
        [
            "_plain",
            "_boot",
            "_run",
            "_say",
            "_late",         // exported, called by nothing
            "sub_100003069", // by its prologue
            "_execl",        // the moved stubs
            "_exit",
            "_puts", // in no table
        ]
    );
    // data among the code, exported too, stays data
    assert_eq!(e.rows("addr _key")[0]["kind"], "data");
    assert_eq!(e.rows("addr _motto")[0]["kind"], "string");
    // an import called through a table of the moved stubs' addresses
    assert_eq!(loc_fns(&e.rows("find calls _execl")), ["_run"]);
    assert_eq!(loc_fns(&e.rows("find calls _exit")), ["_late"]);
    // one called through its pointer, its name the stub's
    let r = e.rows("xref to _puts");
    assert_eq!(col(&r, "loc kind via"), ["_say+0xb call __imp__puts"]);
    // what the pass did is the baseline's, and once
    has(&e.ok("export"), &["nothing differs from the baseline"]);
    e.obj("open --recover");
    assert_eq!(e.rows("fn ls").len(), fns.len());
    // without the pass
    let plain = Env::new(&["moved"]);
    plain.obj("open moved --no-recover");
    assert_eq!(plain.rows("addr _late")[0]["kind"], "data");
}
