//! C++: vtables, registrations, RTTI, virtual calls and their types, a thinned kext.

use super::*;

#[test]
fn cxx_arm64e() {
    let objects = ["pac-macho.o", "iokit.o", "kernelcache.o", "kext.o"];
    let e = Env::new(&objects);
    for f in objects {
        e.obj(&["open", f]);
    }

    // ── pac-macho: classes from vtable symbols, calls named by their PAC hash
    e.ok("use pac-macho");
    assert_eq!(
        col(&e.rows("class ls"), "class slots"),
        ["Arm 3", "Base 2", "Chan 2", "Dev 2"]
    );
    // the pure slot's method named as Dev and Arm hold it
    let base = e.rows("class slots Base");
    assert_eq!(
        col(&base, "target pure method"),
        ["Base::stop - -", "___cxa_pure_virtual true Base::boot"]
    );
    let arm = e.rows("class slots Arm");
    assert_eq!(
        col(&arm, "target"),
        ["Base::stop", "Arm::boot", "Arm::tune"]
    );

    // xref to: the call whose discriminator names Base::boot, Chan::submit's
    // through the same slot left out (a note says so)
    let o = e.run("xref to Dev::boot -f 'kind = call'");
    has(&o.err, &["1 call through the same slot left out"]);
    assert_eq!(
        col(&jsonl(&o.out), "loc slot disc method"),
        ["_call_boot+0x3c 0x8 0xcdd Base::boot"]
    );
    // the method as Base declares it (pure virtual: no function), and the slot
    let calls = |t: &str| col(&e.rows(&["xref", "to", t, "-f", "kind = call"]), "from");
    assert_eq!(calls("Base::boot"), calls("Dev::boot"));
    assert_eq!(calls("Dev::vtable+0x18"), calls("Dev::boot"));
    let stop = e.rows("xref to Dev::stop -f 'slot = 0x0 AND kind = jump'");
    assert_eq!(
        (loc_fns(&stop), col(&stop, "method")),
        (vec!["_call_stop".into()], vec!["Base::stop".into()])
    );
    let submit = e.rows("xref to Chan::submit -f 'kind = jump'");
    assert_eq!(pick(&submit[0], "disc method"), "0xb59 Chan::submit");
    // open added the references: to every implementation, from Base where
    // stop is declared
    assert_eq!(
        col(&e.rows("xref from _call_boot+0x3c"), "loc"),
        ["Dev::boot", "Arm::boot"]
    );
    assert_eq!(
        col(&e.rows("xref from _call_stop+0x1c"), "loc"),
        ["Base::stop", "Dev::stop"]
    );
    assert_eq!(
        col(&e.rows("cg callers Base::boot"), "name virtual"),
        ["_call_boot true"]
    );
    // a pure virtual method is no function
    e.fails(
        "fn get Base::boot",
        1,
        &["only declared here", "rda xref to Base::boot"],
    );
    has(&e.ok("dis _call_boot+0x3c -n 1"), &["; Base::boot"]);
    assert_eq!(
        pick(&e.obj("info")["recovered"], "virtual_calls virtual_named"),
        "5 5"
    );
    // the slot's offset added from a register (`mov x17, #0x10; add x16, x16, x17`),
    // and the vtable pointer read in a pair (`ldp x16, x8, [x0]`)
    let tune = e.rows("xref to Arm::tune -f 'kind = jump'");
    assert_eq!(
        tune.iter()
            .map(|r| pick(r, "loc slot method"))
            .collect::<Vec<_>>(),
        [
            "_call_tune+0x28 0x10 Arm::tune",
            "_jump_tune+0x24 0x10 Arm::tune"
        ]
    );
    // vtable types: the decompiler calls through the member; pure boot named
    // as the derived classes hold it
    assert_eq!(member_names(&e, "Base_vtbl"), ["stop", "boot"]);
    e.ok(r#"py "idc.SetType(resolve('_call_boot'), 'int __fastcall call_boot(Dev *d);')""#);
    let c = e.ok("dec _call_boot");
    assert!(c.contains("d->boot(d)") && !c.contains("+ 8"), "{c}");

    // ── iokit: the class tree from OSMetaClass registrations
    e.ok("use iokit");
    let c = e.rows("class ls");
    let row = |n: &str| c.iter().find(|r| r["class"] == n).unwrap().clone();
    assert_eq!(pick(&row("Drv"), "bases size"), r#"["IOService"] 136"#);
    assert_eq!(row("Sub")["size"], 0x12345, "mov and movk");
    assert_eq!(
        row("Look")["bases"],
        json!(["OSObject"]),
        "base loaded once into x19"
    );
    // an abstract class without a vtable
    assert_eq!(pick(&row("Mid"), "vtable"), "-");
    assert!(row("Drv").get("metaclass").is_some() && row("Sub").get("metaclass").is_none());
    assert!(
        c.iter()
            .all(|r| !r["class"].as_str().unwrap().contains("MetaClass"))
    );
    // the class's structure as big as its objects, and its base's derived
    // one: a member set on the base shows in the derived class's methods
    assert_eq!(
        pick(&e.rows("type ls -f 'name = Drv'")[0], "size fixed"),
        "136 true"
    );
    has(
        &e.ok("type get Sub"),
        &["struct __fixed(0x12345) __cppobj Sub : Drv"],
    );
    // not an abstract class's: through its base's shorter vtable a call
    // past the base's slots prints as `__vftable[1].x`
    assert!(!e.ok("type get Mid").contains(':'));
    e.ok("type field Drv 0x80 state int");
    has(
        &e.ok("dec Sub::state"),
        &["return (unsigned int)this->state;"],
    );
    assert_eq!(
        col(&e.rows("class fields Sub"), "offset member"),
        ["0x80 Drv.state"]
    );
    for t in ["Sub.state", "Drv.state"] {
        assert_eq!(
            col(&e.rows(&["xref", "to", t]), "loc kind"),
            ["Sub::state read"],
            "{t}"
        );
    }
    e.fails(
        "type field Sub 0x80 x int",
        2,
        &[
            "0x80 of Sub is in its base Drv",
            "rda type field Drv 0x80 x int",
        ],
    );

    // a member's reads and writes, from the functions that may touch it
    e.ok("type apply _call_boot '__int64 (Drv *d)'");
    assert_eq!(
        col(&e.rows("xref to Drv_vtbl.boot"), "loc kind"),
        ["_call_boot+0x14 read"]
    );
    let o = e.run("xref to Drv.__vftable");
    has(&o.err, &["at offset 0: only functions taking a Drv *"]);
    assert_eq!(col(&jsonl(&o.out), "loc"), ["_call_boot"]);
    e.fails(
        "xref to Drv.nope",
        1,
        &["Drv has no member nope", "__vftable"],
    );
    assert_eq!(e.obj("class get Mid")["derived"], json!(["Leaf"]));
    // an abstract class's slots: the vtables of the classes deriving from it
    let o = e.run("class slots Mid -f 'slot = 0x8'");
    has(&o.err, &["Mid has no vtable here", "(Leaf)"]);
    assert_eq!(col(&jsonl(&o.out), "class target"), ["Leaf Leaf::ping"]);
    for t in ["Leaf::ping", "Mid::ping"] {
        let p = e.rows(&["xref", "to", t, "-f", "slot = 0x8 AND kind = jump"]);
        assert_eq!(col(&p, "method"), ["Mid::ping"], "{t}");
    }
    let s = e.rows("xref to Drv::start -f 'kind = jump'");
    assert_eq!(pick(&s[0], "disc method"), "0x3c68 IOService::start");
    // super::boot() goes through Drv's own vtable
    let b = e.rows("xref to Drv::boot -f 'slot = 0x10 AND kind = jump'");
    assert_eq!(loc_fns(&b), ["_call_boot", "_super_boot"]);
    assert_eq!(col(&b, "vtable"), ["-", "Drv::vtable"]);
    assert_eq!(
        loc_fns(&e.rows("xref to Sub::boot -f 'kind = jump'")),
        ["_call_boot"]
    );
    assert_eq!(e.obj("info")["recovered"]["virtual_named"], 7);
    assert_eq!(
        col(&e.rows("xref from _super_boot+0x14"), "loc"),
        ["Drv::boot"]
    );
    // a kernelcache's vtable under IDA 9.5: its address point named too,
    // typed, the slots' references from the point
    let point = "N.get_name_ea(BADADDR, '__ZTV3Drv') + 0x10";
    let boot = "N.get_name_ea(BADADDR, '__ZN3Drv4bootEv')";
    e.ok(&["py", &format!("import ida_name as N, ida_xref as X; p, b = {point}, {boot}; [N.set_name(p, 'Drv::vtable', N.SN_NOCHECK), X.del_dref(p + 0x10, b), X.add_dref(p, b, X.dr_O)]")]);
    let b = e.rows("xref to Drv::boot -f 'slot = 0x10'");
    assert_eq!(
        col(&b, "loc kind"),
        [
            "_call_boot+0x20 jump",
            "_super_boot+0x14 jump",
            "Drv::vtable+0x10 offset"
        ]
    );
    assert_eq!(
        pick(&e.rows("addr Drv::vtable+0x10")[0], "vtable slot"),
        "Drv::vtable 0x10"
    );
    e.ok(&["py", &format!("import ida_name as N, ida_xref as X; p, b = {point}, {boot}; [N.set_name(p, ''), X.del_dref(p, b), X.add_dref(p + 0x10, b, X.dr_O)]")]);

    // ── kernelcache: a pure slot holds the kernel's own ___cxa_pure_virtual;
    // each slot also as the target syntax writes it, two words further
    e.ok("use kernelcache");
    assert_eq!(
        col(&e.rows("class slots AGXFirmware"), "target method loc"),
        [
            "AGXFirmware::init - AGXFirmware::vtable+0x10",
            "___cxa_pure_virtual AGXFirmware::bootFirmware AGXFirmware::vtable+0x18",
            "___cxa_pure_virtual - AGXFirmware::vtable+0x20",
        ]
    );
    // IDA 9.5's names: a stripped kernel's vtable named at its address
    // point (no symbol at its start), a part of another typed inside it
    e.ok(r#"py "import ida_name as N; v = N.get_name_ea(BADADDR, '__ZTV11AGXFirmware'); [N.set_name(v, ''), N.set_name(v + 0x10, 'AGXFirmware::vtable', N.SN_NOCHECK), N.set_name(v + 0x18, 'OSObject::vtable_1', N.SN_NOCHECK)]""#);
    assert_eq!(
        col(&e.rows("class slots AGXFirmware"), "target method"),
        [
            "AGXFirmware::init -",
            "___cxa_pure_virtual AGXFirmware::bootFirmware",
            "___cxa_pure_virtual -",
        ]
    );
    e.ok(r#"py "import ida_name as N; v = N.get_name_ea(BADADDR, 'AGXFirmware::vtable') - 0x10; [N.set_name(v + 0x10, ''), N.set_name(v + 0x18, ''), N.set_name(v, '__ZTV11AGXFirmware', N.SN_NOCHECK)]""#);
    // the method as first declared, not AGXArmFirmware's own 0xe4ab
    let x = e.rows("xref to AGXArmFirmware::bootFirmware -f 'kind = call'");
    assert_eq!(
        pick(&x[0], "loc disc method"),
        "call_boot+0x38 0xb2c6 AGXFirmware::bootFirmware"
    );
    // not ___cxa_pure_virtual
    assert_eq!(
        col(&e.rows("xref from call_boot+0x38"), "loc"),
        ["AGXArmFirmware::bootFirmware"]
    );
    // typed as AGXArmFirmware holds it, `this` the vtable's class; powerOff:
    // no class holds it
    let m = members(&e, "AGXFirmware_vtbl");
    assert!(
        m.len() == 3
            && m[1].starts_with("bootFirmware: __int64 (__fastcall *)(AGXFirmware *")
            && m[2] == "slot_10: void *",
        "{m:?}"
    );

    // ── kext: arm64 without PAC: every call through the slot may reach it
    e.ok("use kext");
    let x = e.rows("xref to Dev::boot -f 'kind = call'");
    assert_eq!(loc_fns(&x), ["call_boot", "call_dev_boot", "call_submit"]);
    assert!(x.iter().all(|r| pick(r, "maybe disc") == "true -"), "{x:?}");
    assert_eq!(
        loc_fns(&e.rows("xref to Dev::fresh -f 'kind = call'")),
        ["call_fresh"]
    );
    has(
        &e.run("cg callers Dev::boot").err,
        &["3 more virtual calls may reach it"],
    );
    assert_eq!(
        member_names(&e, "Dev_vtbl"),
        ["dtor_Dev", "dtor_Dev_1", "stop", "boot", "fresh"]
    );
}

#[test]
fn cxx_across_images() {
    let objects = ["family.o", "driver.o"];
    let e = Env::new(&objects);
    for f in objects {
        e.obj(&["open", f]);
    }

    // ── another image's calls: the family calls the driver's overrides
    // through its own classes' slots (xref to --in)
    let o = e.run("-d driver xref to Drv::start --in family");
    assert_eq!(
        col(&jsonl(&o.out), "loc slot disc method"),
        ["_fam_start+0x20 0x8 0x3c68 IOService::start"]
    );
    // FamBase, above Fam: a base the driver knows nothing of, the family's
    // class tree has; Chan, with a boot of its own in the slot, is no base
    let o = e.run("-d driver xref to Drv::boot --in family");
    assert_eq!(
        col(&jsonl(&o.out), "loc method"),
        ["_fam_boot+0x20 FamBase::boot"]
    );
    has(
        &o.err,
        &["1 call in family calls Chan::boot", "no base of Drv"],
    );
    let calls = |a: &str| col(&e.rows(a), "loc method");
    // the method as the driver's registration names its base (Fam), and a
    // class without one (Pipe)
    assert_eq!(
        calls("-d driver xref to Drv::tick --in family"),
        ["_fam_tick+0x20 Fam::tick"]
    );
    assert_eq!(
        calls("-d driver xref to Pipe::flush --in family"),
        ["_pipe_flush+0x1c UPPipe::flush"]
    );
    // the driver's direct calls: by address (EXTERN_CALLS there), by symbol
    assert_eq!(
        col(
            &e.rows("-d family xref to Fam::helper --in driver"),
            "loc kind"
        ),
        ["_drv_helper call"]
    );
    assert_eq!(
        col(
            &e.rows("-d family xref to Fam::assist --in driver"),
            "loc kind"
        ),
        ["_drv_assist jump"]
    );
    // the calls into another image, named as a database holding it names
    // them; one undo takes them back; a C symbol as the C prints it
    assert!(e.ok("-d driver dec drv_helper").contains("ext_1000()"));
    assert_eq!(
        pick(&e.obj("-d driver sym copy family"), "named addresses from"),
        "1 1 family"
    );
    has(&e.ok("-d driver dec drv_helper"), &["return Fam::helper("]);
    e.ok("-d driver undo");
    assert!(e.ok("-d driver dec drv_helper").contains("ext_1000()"));
    e.fails("-d driver sym copy driver", 2, &["OTHER is this database"]);
    // one call named as the import holding the name is: IDA adds `_0`,
    // which the C leaves out; another function's name stays its own
    let o = e.run("-d driver sym rename ext_1000 Fam::assist");
    assert!(o.code == 0 && o.out.contains("Fam::assist_0"), "{o:?}");
    has(
        &o.err,
        &[
            "Fam::assist names the import at 000000f0: this address is Fam::assist_0, \
             which Hex-Rays prints as Fam::assist",
        ],
    );
    has(&e.ok("-d driver dec drv_helper"), &["return Fam::assist("]);
    e.ok("-d driver undo");
    e.fails(
        "-d driver sym rename drv_assist Fam::assist",
        1,
        &[
            "Fam::assist already names 000000f0",
            "`rda sym rm 000000f0` frees it",
        ],
    );
    let o = e.run("-d family xref to FamBase::boot --in driver");
    assert!(o.code == 0 && o.out.is_empty(), "{o:?}");
    has(
        &o.err,
        &[
            "nothing in driver calls or refers to FamBase::boot: no virtual call goes through slot 0x10",
        ],
    );
    has(
        &e.run("-d driver cg callers Drv::boot").err,
        &["a vtable holds it", "`rda xref to Drv::boot --in OTHER`"],
    );
    // a method no function has here: Pipe holds the family's reset
    has(
        &e.run("-d driver xref to Pipe::reset").err,
        &["no call here reaches Pipe::reset; a call from another image"],
    );
    e.fails(
        "-d driver xref to Drv::boot --in driver",
        2,
        &["OTHER is this database"],
    );
    e.fails(
        "-d driver xref to '*(__ZN3Drv10gMetaClassE + 8)' --in family",
        2,
        &["--in OTHER looks for a function, a method or an address"],
    );
    // `Class::vtable+N` is an offset from the symbol: the note gives the slot
    has(
        &e.run("-d driver xref to Pipe::vtable+0x18").err,
        &[
            "Pipe::vtable+0x18 is slot 0x8: a slot counts from the address point, 0x10 past the symbol",
        ],
    );
    // naming a stripped image's vtable: `Class::vtable` stores its symbol, and
    // the class is read from it; its address point (slot 0) is no start
    e.ok("-d driver sym rm Pipe::vtable");
    assert_eq!(col(&e.rows("-d driver class ls"), "class"), ["Drv"]);
    e.fails(
        "-d driver sym rename 0xa0 Pipe::vtable",
        2,
        &["`rda sym rename 00000090 Pipe::vtable`"],
    );
    e.ok("-d driver sym rename 0x90 Pipe::vtable");
    assert_eq!(e.rows("-d driver addr 0x90")[0]["mangled"], "_ZTV4Pipe");
    assert_eq!(
        col(&e.rows("-d driver class ls"), "class slots"),
        ["Drv 4", "Pipe 2"]
    );
    e.ok("-d driver undo");
    e.ok("-d driver undo");
    // an object file's segments are all executable: its strings are listed
    assert_eq!(
        col(&e.rows("-d family str ls"), "value"),
        ["FamBase", "Fam", "Chan"]
    );

    // an address another database maps is named; one its EXTERN_CALLS
    // segment covers, a call's target there, is none of its
    e.fails("-d driver mem read 1080 8", 1, &["it is in family"]);
    let o = e.run("-d family mem read 1800 8");
    assert!(o.code == 1 && !o.err.contains("it is in"), "{o:?}");
}

#[test]
fn cxx_bases_and_this() {
    let e = Env::new(&["inherit.o"]);
    e.obj("open inherit.o");

    // each method's `this`, from its mangled name where IDA made no
    // prototype: a template class's, a type the database lacks
    let sig = |f: &str| {
        e.obj(&["fn", "get", f])["signature"]
            .as_str()
            .unwrap()
            .to_string()
    };
    has(&sig("G1::Chin::wire"), &["(G1::Chin *this, Unknown *)"]);
    has(
        &sig("Stack<int>::shrink"),
        &["(Stack<int> *this, unsigned int)"],
    );
    // a tail call passes it on
    has(
        &e.ok("dec 'Stack<int>::reset'"),
        &["Stack<int>::grow(this)"],
    );
    // a base without a vtable gets a structure: the decompiler shows it
    has(&e.ok("dec G1::Com::irq"), &["G1::Com *this"]);
    // a1 is still the first argument, named this now
    assert_eq!(
        e.obj("lvar retype 'Stack<int>::grow' a1 'Stack<int> *'")["name"],
        "this"
    );
    // a command a tip suggests is one a shell runs: `<int>` quoted
    e.fails(
        "lvar rename 'Stack<int>::grow' nope x",
        1,
        &["`rda lvar ls 'Stack<int>::grow'` lists them"],
    );
    e.ok("undo");
    assert_eq!(
        pick(&e.rows("type ls -f 'name = Unknown'")[0], "kind declared"),
        "struct true"
    );

    // a call of a method first declared in a base the compiler left no
    // vtable for: Fend, known by the release G1::Chin's vtable holds;
    // Other::kick's through the same slot left out
    let o = e.run("xref to G1::Com::irq -f 'kind = jump'");
    has(&o.err, &["1 call through the same slot left out"]);
    assert_eq!(
        col(&jsonl(&o.out), "loc method"),
        ["_call_irq+0x24 Fend::irq"]
    );
    assert_eq!(col(&e.rows("xref to Fend::irq"), "loc"), ["_call_irq+0x24"]);
    assert_eq!(
        col(&e.rows("xref from _call_irq+0x24"), "loc"),
        ["G1::Com::irq"]
    );
    assert_eq!(col(&e.rows("cg callers Fend::irq"), "name"), ["_call_irq"]);
    // a base nothing here shows: named, its hash tested
    let o = e.run("xref to Iface::kick");
    assert!(o.code == 0 && o.out.is_empty(), "{o:?}");
    has(
        &o.err,
        &["no call has the PAC discriminator of Iface::kick"],
    );
    assert_eq!(e.obj("info")["recovered"]["virtual_named"], 2);

    // the bases are classes, with the classes deriving from them
    let c = e.rows("class ls");
    assert_eq!(
        col(&c, "class"),
        ["Fend", "G1::Chin", "G1::Com", "Other", "Stack<int>"]
    );
    assert_eq!(e.obj("class get Fend")["derived"], json!(["G1::Chin"]));
    let s = e.rows("class slots Fend -f 'slot = 0x8' -q");
    assert_eq!(col(&s, "class target"), ["G1::Chin G1::Com::irq"]);
    // the table of names after Stack<int>'s 3 slots is no part of it
    assert_eq!(
        col(&e.rows(r#"class ls -f "class = 'Stack<int>'""#), "slots"),
        ["3"]
    );
    let after = &e.rows("addr 'Stack<int>::vtable+0x28'")[0];
    assert!(
        after.get("slot").is_none() && after["loc"] == "__const+0x70",
        "{after}"
    );
    assert_eq!(
        col(&e.rows("xref to Lfab"), "loc vtable"),
        ["__const+0x70 -"]
    );

    // a prototype someone set stays theirs when a pass retypes its `this`
    // (passes a newer rda runs move the baseline): the export keeps it
    e.ok("type apply Other::kick 'int f(G1::Chin *this, int mode)'");
    e.ok("open inherit --recover");
    assert_eq!(
        sig("Other::kick"),
        "int __fastcall Other::kick(Other *this, int mode)"
    );
    let x = e.ok("export");
    has(
        &x,
        &["type apply 00000080 'int __fastcall(Other *this, int mode)'"],
    );
}

/// Classes with several bases and virtual ones, in GCC's vtables (a 32-bit
/// library's) and in Microsoft's.
#[test]
fn cxx_several_bases() {
    let e = Env::new(&["bases", "bases.obj", "bases.exe"]);
    let slots = |db: &str, c: &str| col(&e.rows(&["-d", db, "class", "slots", c]), "slot target");

    // ── the library: no class for the GOT's pointer to a vtable
    // (`_ZTV4File_ptr`)
    e.obj("open bases");
    let c = e.rows("-d bases class ls -f 'class !~ __cxxabiv1'");
    assert_eq!(
        col(&c, "class bases slots"),
        [
            r#"Diamond ["Left","Right"] 2"#,
            r#"File ["Reader","Writer"] 4"#,
            r#"Late ["Node"] 1"#,
            r#"Left ["Node"] -"#,
            "Node - -",
            "Reader - -",
            r#"Right ["Node"] -"#,
            "Writer - -",
            "net::Ring<char> - 1",
        ]
    );
    // Writer's part of File's vtable starts with its offset (-8): no slot,
    // but a vtable of its own
    assert_eq!(
        slots("bases", "File"),
        [
            "0x0 File::read",
            "0x4 Reader::peek",
            "0x8 File::write",
            "0xc File::close",
            "0x0 `non-virtual thunk to'File::write",
            "0x4 Writer::flush"
        ]
    );
    let parts = |db: &str, class: &str| {
        col(
            &e.rows(&["-d", db, "class", "slots", class]),
            "slot base offset",
        )
    };
    assert_eq!(
        parts("bases", "File")[3..],
        ["0xc - -", "0x0 Writer 0x8", "0x4 Writer 0x8"]
    );
    // Diamond's starts with the offset of its virtual base, Node
    assert_eq!(
        slots("bases", "Diamond"),
        [
            "0x0 Left::left",
            "0x4 Diamond::id",
            "0x0 Right::right",
            "0x0 `virtual thunk to'Diamond::id"
        ]
    );
    // where a virtual base is, its RTTI doesn't say: no name
    assert_eq!(
        parts("bases", "Diamond"),
        ["0x0 - -", "0x4 - -", "0x0 Right 0x8", "0x0 - 0x10"]
    );
    let first = &e.rows("-d bases class slots Diamond")[0];
    assert_eq!(first["loc"], "Diamond::vtable+0xc");
    let of_id = e.rows("-d bases xref to Diamond::id -f 'kind = offset'");
    assert!(
        col(&of_id, "slot vtable").contains(&"0x4 Diamond::vtable".into()),
        "{of_id:?}"
    );

    // the name IDA gives the rest of a vtable past those (`_ZTV4Late_0`) is
    // no class of its own
    let late = &e.rows("-d bases class slots Late")[0];
    assert_eq!(pick(late, "loc target"), "Late::vtable+0xc Late::id");
    // a structure has no virtual base at its start: where one is, is not its
    // to say
    assert_eq!(e.ok("-d bases type get Late").matches("Node").count(), 0);

    // ── Microsoft's names, demangled everywhere
    e.obj("open bases.obj --name obj");
    let fns = col(&e.rows("-d obj fn ls -f 'NOT thunk'"), "name");
    for f in ["File::read", "Diamond::id", "net::Ring<char>::push", "use"] {
        assert!(fns.contains(&f.to_string()), "{f}: {fns:?}");
    }
    assert!(fns.iter().all(|f| !f.starts_with('?')), "{fns:?}");
    assert_eq!(
        e.obj("-d obj fn get File::read")["mangled"],
        "?read@File@@UEAAHH@Z"
    );
    // a class's vtable is its first base's part; `File::vtable` names it too
    assert_eq!(
        slots("obj", "File"),
        [
            "0x0 File::read",
            "0x8 Reader::peek",
            "0x10 File::close",
            "0x0 File::write",
            "0x8 Writer::flush"
        ]
    );
    let t = &e.rows("-d obj addr File::vtable+0x8")[0];
    assert_eq!(
        pick(t, "loc target"),
        "File::vtable{Reader}+0x8 Reader::peek"
    );
    assert_eq!(
        e.obj("-d obj class get Diamond")["bases"],
        json!(["Left", "Right"])
    );

    // Late's only vtable is Node's part of it, which no pointer at its start
    // leads to
    assert_eq!(slots("obj", "Late"), ["0x0 Late::id"]);
    let late = e.ok("-d obj type get Late");
    assert!(
        !late.contains("__vftable") && !late.contains("Node"),
        "{late}"
    );

    // ── a stripped program: classes, bases and vtables from RTTI alone
    e.obj("open bases.exe --name exe");
    assert_eq!(
        col(&e.rows("-d exe class ls"), "class bases slots"),
        [
            r#"Diamond ["Left","Right"] 1"#,
            r#"File ["Reader","Writer"] 3"#,
            r#"Late ["Node"] 1"#,
            r#"Left ["Node"] 1"#,
            "Node - 1",
            "Reader - -",
            r#"Right ["Node"] 1"#,
            "Writer - -",
            "net::Ring<char> - 1",
        ]
    );
    assert_eq!(
        parts("exe", "File")[2..],
        ["0x10 - -", "0x0 Writer 0x10", "0x8 Writer 0x10"]
    );
    assert_eq!(
        parts("exe", "Diamond"),
        ["0x0 - -", "0x0 Right 0x18", "0x0 - 0x30"]
    );
    let table = e.obj("-d exe class get File")["vtable"].clone();
    assert_eq!(e.rows("-d exe addr File::vtable")[0]["address"], table);
}

/// The vtable for a second base is named after the one that has virtual
/// functions, not after an empty one at the same place, by its own vtable or
/// by its being in the object once; and after none where nothing says which.
#[test]
fn an_empty_base_has_no_vtable() {
    let e = Env::new(&["empty_base"]);
    e.obj("open empty_base");
    for (class, base) in [
        ("Window", "Output"),
        ("Panel", "Output"),
        ("Speaker", "Sound"),
        ("Screen", "-"),
    ] {
        assert_eq!(
            col(
                &e.rows(&["class", "slots", class, "-f", "offset = 0x10"]),
                "base offset"
            ),
            [format!("{base} 0x10")],
            "{class}"
        );
    }
}

/// Nor where the vtable is for a base from another library, whose typeinfo
/// isn't here.
#[test]
fn a_base_from_another_library() {
    let e = Env::new(&["imported_base"]);
    e.obj("open imported_base");
    let streambuf = "std::basic_streambuf<char,std::char_traits<char>>";
    assert_eq!(
        e.obj("class get Buffer")["bases"],
        json!(["Input", "Once", streambuf])
    );
    let slots = e.rows(&["class", "slots", "Buffer", "-f", "offset = 0x10"]);
    assert!(slots.len() > 8, "{slots:?}");
    let bases = col(&slots, "base");
    assert!(bases.iter().all(|b| b == streambuf), "{bases:?}");
}

#[test]
fn a_vtable_nothing_refers_to() {
    let e = Env::new(&["unused"]);
    e.obj("open unused");
    assert_eq!(
        col(
            &e.rows("class ls -f 'class !~ __cxxabiv1'"),
            "class vtable slots"
        ),
        ["File 00200240 2", "Reader 00200208 2"]
    );
    // `peek`, that File doesn't override, is in both
    assert_eq!(
        col(&e.rows("class slots Reader"), "address target"),
        ["00200208 sub_201280", "00200210 sub_201290"]
    );
    assert_eq!(e.rows("class slots File")[1]["target"], "sub_201290");
}

#[test]
fn cxx_x86_rtti() {
    let e = Env::new(&["shapes"]);
    e.obj("open shapes");
    // what each store writes, an inlined constructor's vtable pointer too; a
    // store that is its statement needs no use
    let st = e.rows("fn mem main -f 'kind = store'");
    assert!(
        !st.is_empty() && st.iter().all(|r| r.get("value").is_some()),
        "{st:?}"
    );
    assert!(
        st.iter()
            .any(|r| r["value"].as_str().unwrap().starts_with("off_")),
        "{st:?}"
    );
    assert!(st.iter().any(|r| r.get("use").is_none()), "{st:?}");
    // where each load goes
    let ld = e.rows("fn mem main -f 'kind = load'");
    assert!(
        !ld.is_empty()
            && ld
                .iter()
                .all(|r| pick(r, "value") == "-" && r.get("use").is_some()),
        "{ld:?}"
    );
    // classes and bases from RTTI in a stripped binary: Rect's slots ~Rect
    // twice, area, name; Shape's vtable isn't in the binary
    let c = e.rows("class ls");
    assert_eq!(col(&c, "class"), ["geo::Circle", "geo::Rect", "geo::Shape"]);
    assert_eq!(pick(&c[1], "bases slots"), r#"["geo::Shape"] 4"#);
    assert_eq!(pick(&c[2], "vtable"), "-");
    assert_eq!(
        e.obj("class get geo::Shape")["derived"],
        json!(["geo::Circle", "geo::Rect"])
    );
    // x86-64 virtual calls through Rect's area slot: no PAC, so maybe
    let x = e.rows("xref to geo::Rect::vtable+0x20 -f 'kind = call'");
    assert!(
        !x.is_empty() && x.iter().all(|r| pick(r, "slot maybe") == "0x10 true"),
        "{x:?}"
    );
    // by the function = by its slot; find calls: the call sites alone, no
    // vtable slot's reference
    let area = e.rows("class slots geo::Rect")[2]["target"]
        .as_str()
        .unwrap()
        .to_string();
    let by_fn = e.rows(&["xref", "to", &area, "-f", "kind = call"]);
    assert_eq!(col(&by_fn, "from"), col(&x, "from"));
    let calls = e.rows(&["find", "calls", &area]);
    assert_eq!(col(&calls, "from"), col(&x, "from"));
    assert!(e.rows(&["xref", "to", &area]).len() > calls.len());
}

#[test]
fn virtual_call_types() {
    // a call whose discriminator names its method gets the method's
    // prototype: after arm64e's check of the vtable pointer, Hex-Rays'
    // guess at an untyped call drops its arguments (`(…(void))(…)()`)
    let e = Env::new(&["calltype.o"]);
    e.obj("open calltype.o");
    assert_eq!(e.obj("info")["recovered"]["virtual_calls_typed"], 3);
    let c = e.ok("dec _probe");
    has(
        &c,
        &[
            "(__fastcall **)(Reg *, const char *))(**(_QWORD **)(a1 + 0x10) + 8LL))(*(Reg **)(a1 + 0x10), l_power)",
            "(*(Reg **)(a1 + 0x10), l_gated)",
        ],
    );
    assert!(!c.contains("(void)"), "{c}");
    // a call through a vtable the code names (a super call) gets the
    // prototype of the function at that slot
    assert_eq!(
        e.ok(r#"py "t = ida_typeinf.tinfo_t(); ida_nalt.get_op_tinfo(t, resolve('_super_get+0x14'), 0); str(t)""#)
            .trim(),
        "__int64 __fastcall(Reg *__hidden this, const char *)"
    );
    // which `fn mem --depth` goes on into, as into a virtual method that is
    // the only one here: that another image may have its own, it says
    let only = "into the only method here that each may reach (Reg::getProperty)";
    let rows = e.rows("fn mem _super_get --depth 1");
    assert_eq!(col(&rows, "function depth")[1..], ["Reg::getProperty 1"]);
    lacks(
        &e.run("fn mem _super_get --depth 1").err,
        &["only method here"],
    );
    has(
        &e.run("fn mem _probe --depth 1").err,
        &["2 virtual calls went on ", only],
    );
    has(
        &e.ok("dec _super_get"),
        &["super_get(Reg *a1, const char *a2)", "(a1, a2);"],
    );
    // the members a class's methods read and write
    let f = e.rows("class fields Reg");
    assert_eq!(
        col(&f, "offset size reads writes"),
        ["0x10 4 0 1", "0x14 4 1 1", "0x18 1 1 0"]
    );
    assert!(f.iter().all(|r| r["in"] == json!(["Reg::reset"])), "{f:?}");
    // a clone's call names the clone, not the function it copies
    has(&e.ok("dec Reg::check"), &["Reg::check.cold.1("]);
    assert_eq!(
        e.obj("fn get Reg::check.cold.1")["mangled"],
        "__ZN3Reg5checkEi.cold.1"
    );
    // a call typed by hand keeps its type when the passes run again
    e.ok(r#"py "t = ida_typeinf.tinfo_t(); ida_typeinf.parse_decl(t, None, 'int f(void *self, const char *key, int dflt);', ida_typeinf.PT_SIL); ida_nalt.set_op_tinfo(0x8c, 0, t)""#);
    e.obj("open --recover");
    has(&e.ok("dec _probe"), &["l_gated, "]);
}

#[test]
fn external_methods_named() {
    // a stripped user client's handlers, named by the tables its
    // externalMethod hands dispatchExternalMethod (one of two, by CSEL):
    // each says what its entries check, is typed as an action and refers
    // back to its entries; one several selectors share is named by them
    let e = Env::new(&["dispatch.o"]);
    e.obj("open dispatch.o");
    assert_eq!(
        col(&e.rows("fn ls externalMethod_"), "name"),
        [
            "DemoUserClient::externalMethod_0",
            "DemoUserClient::externalMethod_1",
            "DemoUserClient::externalMethod_2_3",
            "DemoUserClient::externalMethod_0_3"
        ]
    );
    let f = e.obj("fn get DemoUserClient::externalMethod_1");
    assert_eq!(
        f["signature"],
        "int __fastcall DemoUserClient::externalMethod_1(DemoUserClient *target, void *reference, void *arguments)"
    );
    assert_eq!(
        f["comment"],
        "external method 1 of DemoUserClient (the IOExternalMethodDispatch2022 table at 0x98, which \
         DemoUserClient::externalMethod dispatches): in 2 scalars and a 0x10-byte structure, out 1 scalar; \
         may run async; entitlement 'com.apple.private.demo-submit'"
    );
    has(
        &e.ok("fn get DemoUserClient::externalMethod_2_3 --fields comment"),
        &[
            "external methods 2–3 of DemoUserClient",
            "): 2: in a structure of any size, out nothing; 3: in 1 scalar, out nothing",
        ],
    );
    has(
        &e.ok("fn get DemoUserClient::externalMethod_0_3 --fields comment"),
        &[
            "external methods 0–3 of DemoUserClient (the IOExternalMethodDispatch2022 table at 0x138, ",
            "): in nothing, out nothing",
        ],
    );
    assert_eq!(
        col(
            &e.rows("xref to DemoUserClient::externalMethod_1"),
            "loc kind"
        ),
        ["l_methods+0x28 offset"]
    );
    assert_eq!(
        e.rows("xref to DemoUserClient::externalMethod_0_3").len(),
        4
    );
    // a table a function of no class hands over: comments, no names
    let other = e.obj("fn get 0x70");
    assert_eq!(other["name"], "sub_70");
    has(
        other["comment"].as_str().unwrap(),
        &[
            "external method 0 (the IOExternalMethodDispatch2022 table at 0x1d8, which _demo_dispatch dispatches)",
        ],
    );
    let info = e.obj("info");
    assert_eq!(info["recovered"]["dispatch_tables"], 3);
    assert_eq!(info["recovered"]["external_methods_named"], 4);
    // a name and a comment given by hand stay when the passes run again
    e.ok("sym rename DemoUserClient::externalMethod_2_3 close_session");
    e.ok("cmt set close_session 'ends it' --kind func");
    e.obj("open --recover");
    let f = e.obj("fn get close_session");
    assert_eq!(f["comment"], "ends it");
    assert_eq!(e.obj("info")["recovered"]["external_methods_named"], 0);
}

#[test]
fn legacy_external_methods_named() {
    // the older way: externalMethod hands IOUserClient::externalMethod the
    // selector's entry, `&table[selector]` below its bound (one of two
    // tables, by CSEL) or one of its own for a selector it compares with
    // (by a branch, by CSEL); an entry with no handler is left
    let e = Env::new(&["legacy.o"]);
    e.obj("open legacy.o");
    assert_eq!(
        col(&e.rows("fn ls externalMethod_"), "name"),
        [
            "LegacyUserClient::externalMethod_0",
            "LegacyUserClient::externalMethod_2",
            "LegacyUserClient::externalMethod_0_2",
            "LegacyUserClient::externalMethod_7",
            "LegacyUserClient::externalMethod_9"
        ]
    );
    let f = e.obj("fn get LegacyUserClient::externalMethod_2");
    assert_eq!(
        f["comment"],
        "external method 2 of LegacyUserClient (the IOExternalMethodDispatch table at 0x98, which \
         LegacyUserClient::externalMethod dispatches): in a 0x20-byte structure, out 2 scalars"
    );
    assert_eq!(
        f["signature"],
        "int __fastcall LegacyUserClient::externalMethod_2(LegacyUserClient *target, void *reference, IOExternalMethodArguments *arguments)"
    );
    has(
        &e.ok("fn get LegacyUserClient::externalMethod_0_2 --fields comment"),
        &["external methods 0–2 of LegacyUserClient (the IOExternalMethodDispatch table at 0xe0, "],
    );
    has(
        &e.ok("fn get LegacyUserClient::externalMethod_7 --fields comment"),
        &[
            "external method 7 of LegacyUserClient (the IOExternalMethodDispatch at 0x128, ",
            "in a structure of any size, out a structure of any size",
        ],
    );
    has(
        &e.ok("fn get LegacyUserClient::externalMethod_9 --fields comment"),
        &[
            "external method 9 of LegacyUserClient (the IOExternalMethodDispatch at 0x140, ",
            "in 2 scalars, out 1 scalar",
        ],
    );
    assert_eq!(
        col(
            &e.rows("xref to LegacyUserClient::externalMethod_2"),
            "loc kind"
        ),
        ["l_methods+0x30 offset"]
    );
    let info = e.obj("info");
    assert_eq!(info["recovered"]["dispatch_tables"], 4);
    assert_eq!(info["recovered"]["external_methods_named"], 5);
}

#[test]
fn kernel_tables_named() {
    // a stripped kernel's system calls and mach traps named from the names
    // it keeps (one handler several names share left), and its MIG
    // routines commented with their message IDs
    let e = Env::new(&["systables.o"]);
    e.obj("open systables.o");
    assert_eq!(
        col(&e.rows("fn ls --fields address,name"), "address name"),
        [
            "00000000 _start",
            "00000004 sub_4",
            "0000000c _exit",
            "00000014 _fork",
            "0000001c _read",
            "00000024 _kern_invalid",
            "0000002c __kernelrpc_mach_vm_allocate_trap",
            "00000034 _mach_reply_port",
            "0000003c sub_3C",
            "00000044 sub_44",
            "0000004c sub_4C",
            "00000054 sub_54",
        ]
    );
    let comment = |f: &str| e.obj(&["fn", "get", f, "--fields", "comment"])["comment"].clone();
    assert_eq!(
        comment("_read"),
        "BSD system call 3, read (the table at 0xc0): 3 arguments (12 bytes)"
    );
    assert_eq!(
        comment("sub_4"),
        "BSD system calls 0, 4 (the table at 0xc0)"
    );
    assert_eq!(
        comment("_kern_invalid"),
        "mach traps 0–9 (the table at 0x138), each kern_invalid"
    );
    assert_eq!(
        comment("__kernelrpc_mach_vm_allocate_trap"),
        "mach trap 10, _kernelrpc_mach_vm_allocate_trap (the table at 0x138): 4 arguments"
    );
    assert_eq!(
        comment("sub_44"),
        "MIG routine 3200 (the subsystem 3200–3202 at 0x2c0): 5 argument words, a reply of at most 0x2c bytes"
    );
    assert_eq!(
        comment("sub_54"),
        "the work of MIG routine 3202 (the subsystem 3200–3202 at 0x2c0)"
    );
    assert_eq!(
        comment("sub_3C"),
        "the server routine of the MIG subsystem 3200–3202 at 0x2c0"
    );
    let r = &e.obj("info")["recovered"];
    assert_eq!(
        (
            &r["syscalls_named"],
            &r["mach_traps_named"],
            &r["mig_subsystems"]
        ),
        (&json!(3), &json!(3), &json!(1))
    );
}

#[test]
fn a_type_ida_refuses_costs_one_class() {
    // a person's structure with a member across the vtable pointer's end:
    // IDA can't lay `__vftable` out in it, and its API raises. The class
    // is skipped, the rest of `open` goes on
    let e = Env::new(&["inherit.o"]);
    e.obj("open inherit.o --no-recover");
    e.ok(&[
        "type",
        "create",
        "struct __fixed(0x10) Other { __at(0x0004) int a; __at(0x0008) long b; };",
    ]);
    e.ok("open --recover");
    let r = &e.obj("info")["recovered"];
    assert_eq!(pick(r, "vtable_types vtable_types_kept"), "2 1");
    let refused = r["vtable_types_refused"][0].as_str().unwrap();
    assert!(refused.starts_with("Other: "), "{r:?}");
    has(&e.ok("type get Other"), &["int a;"]);
    // a pass that raises costs its own finds: the others run, the note and
    // `info` name it, and only `--recover` runs it again
    e.ok(&["py", BREAK]);
    let o = e.run("open --recover");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &[
            "the recovery pass strings (wide strings) stopped on an error",
            "ZeroDivisionError",
        ],
    );
    let info = e.obj("info");
    has(
        info["passes_failed"]["strings"].as_str().unwrap(),
        &["ZeroDivisionError"],
    );
    assert_eq!(info["recovered"]["vtable_types_kept"], 1, "{info:?}");
    let o = e.run("fn ls --limit 1");
    assert!(o.code == 0 && o.err.is_empty(), "{o:?}");
    e.ok("close"); // the broken pass is that process's
    e.ok("open --recover");
    let info = e.obj("info");
    assert!(info.get("passes_failed").is_none(), "{info}");
}

#[test]
fn a_guess_a_pass_retypes_is_no_work() {
    // IDA's guess of a method's prototype changed after the baseline, in a
    // database with no record of it; then a pass gives the method its own.
    // Neither is a person's. One a person gave stays theirs
    for (guess, says) in [(true, "nothing differs"), (false, ": 1 prototype\n")] {
        let e = Env::new(&["inherit.o"]);
        e.obj("open inherit.o --no-recover");
        let guessed = if guess { "ida_nalt.clr_userti(ea)" } else { "" };
        // G1::Chin::wire, whose symbol's types IDA can't read
        let code = format!(
            "import ida_nalt, idc\nea = 0x70\nassert idc.SetType(ea, 'int f(int a, int b);')\n{guessed}\n"
        );
        e.ok(&["py", &code]);
        e.ok("open --recover");
        has(&e.ok("export"), &[says]);
    }
}

/// Makes the wide strings' pass raise in this process.
const BREAK: &str = "
import importlib
r = importlib.import_module(rda.__name__ + '.recover')
i = [p[0] for p in r.PASSES].index('strings')
r.PASSES[i] = (*r.PASSES[i][:3], lambda: 1 // 0)
";

#[test]
fn thin_kext_names() {
    // a kext thinned out of a kernelcache reaches the kernel through a
    // stub's GOT cell and inherits its methods: the `imports` pass gives
    // each address an `ext_…` name, `sym copy KC` names them from the
    // kernelcache file's symbols, the stub as the C prints a symbol
    let e = Env::new(&["thin.o", "kc"]);
    e.obj("open thin.o");
    assert_eq!(e.obj("info")["recovered"]["import_targets"], 2);
    assert_eq!(
        col(&e.rows("class slots Drv"), "target foreign"),
        ["Drv::open -", "07002000 true"]
    );
    assert_eq!(
        pick(&e.obj("sym copy kc"), "named stubs addresses from"),
        "2 1 2 kc"
    );
    has(&e.ok("dec _hello"), &["return IOLog(l_msg);"]);
    assert_eq!(col(&e.rows("find calls IOLog"), "loc"), ["_hello+0x10"]);
    assert_eq!(
        col(&e.rows("class slots Drv"), "target foreign"),
        ["Drv::open -", "OSObject::release true"]
    );
    // one undo takes it back; once the addresses are named, a copy still
    // names a stub named as IDA names one
    e.ok("undo");
    has(&e.ok("dec _hello"), &["j_l_got(l_msg)"]);
    e.ok("sym copy kc");
    e.ok("sym rename IOLog j_l_got");
    assert_eq!(
        pick(&e.obj("sym copy kc"), "named stubs addresses"),
        "0 1 0"
    );
    has(&e.ok("dec _hello"), &["return IOLog(l_msg);"]);
}

#[test]
fn signed_slots_settle_calls() {
    // a stripped firmware's methods have no names, so no name says which
    // method a call's discriminator is; the vtables' slots are signed with
    // their methods' (the authenticated pointers as linked): a call
    // reaches what the slots signed with its discriminator hold, and a
    // call through a signed slot with another one is another method's
    let e = Env::new(&["ring3"]);
    e.obj("open ring3");
    assert_eq!(e.obj("info")["recovered"]["virtual_signed"], 2);
    let calls = |f: &str| col(&e.rows(&["xref", "from", f]), "to slot disc maybe");
    assert_eq!(
        calls("_call_submit"),
        ["00000004 0x0 0x5a17 -", "00000024 0x0 0x5a17 -"]
    );
    assert_eq!(calls("_call_poll"), ["00000034 0x0 0x31c4 -"]);
    assert_eq!(calls("_call_other"), ["- 0x8 0x2222 true"]);
    let o = e.run("xref to sub_4 -f 'kind = jump'");
    assert_eq!(col(&jsonl(&o.out), "from maybe"), ["00000050 -"]);
    has(
        &o.err,
        &["1 call through the same slot left out: its PAC discriminator names another method"],
    );
    assert_eq!(
        col(&e.rows("cg callers sub_34"), "name call_site"),
        ["_call_poll 00000068"]
    );
    // reset's slot is signed with reset's: _call_other calls another method
    assert!(e.rows("find calls sub_14").is_empty());
    assert_eq!(
        col(&e.rows("cg callees _call_other"), "name maybe"),
        ["slot 0x8 true"]
    );
    // the `calls` pass types a call by what those slots hold: one's
    // prototype, several's where they agree but for `this` (`void *`)
    e.ok("type apply sub_4 'int submit(Ring *this, int n)'");
    e.ok("type apply sub_24 'int submit(Sub *this, int n)'");
    e.ok("type apply sub_34 'int poll(Other *this)'");
    e.obj("open --recover");
    let typed = |ea: &str| {
        let code = format!("t = ida_typeinf.tinfo_t(); ida_nalt.get_op_tinfo(t, {ea}, 0); str(t)");
        e.ok(&["py", code.as_str()]).trim().to_string()
    };
    assert_eq!(typed("0x50"), "int __fastcall(void *this, int n)");
    assert_eq!(typed("0x68"), "int __fastcall(Other *this)");
    has(&e.ok("dec _call_submit"), &["return (**a1)(a1, a2);"]);
}

#[test]
fn resolved_slots_are_not_signed() {
    // a kext taken out of a kernelcache holds the pointers its slots
    // resolved to, bit 63 set as a kernel address's: no signature, so no
    // call is settled by one, and none is left out
    let e = Env::new(&["ring4"]);
    e.obj("open ring4");
    assert_eq!(e.obj("info")["recovered"]["virtual_signed"], 0);
    assert_eq!(
        col(
            &e.rows("xref to fffffe0007004004 -f 'kind = jump'"),
            "from maybe"
        ),
        ["fffffe0007004050 true", "fffffe0007004068 true"]
    );
    // a range of such addresses, as they are printed
    assert_eq!(
        e.ok("dis fffffe0007004050..fffffe0007004068"),
        e.ok("dis 0xfffffe0007004050 --end 0xfffffe0007004068")
    );
}

#[test]
fn signed_slots_take_back_references() {
    // a reference the virtual pass made from a call to an implementation
    // its slot's signature rules out (from the method's name, before the
    // signatures were read) goes when the pass runs again
    let e = Env::new(&["ring3"]);
    e.obj("open ring3");
    e.ok("py 'ida_xref.add_cref(0x50, 0x34, ida_xref.fl_JN | ida_xref.XREF_USER)'");
    assert_eq!(col(&e.rows("xref from _call_submit"), "to").len(), 3);
    e.obj("open --recover");
    assert_eq!(e.obj("info")["recovered"]["virtual_xrefs_taken"], 1);
    assert_eq!(
        col(&e.rows("xref from _call_submit"), "to"),
        ["00000004", "00000024"]
    );
}

#[test]
fn a_pointer_to_thumb_code_names_its_function() {
    // its lowest bit is set: `Timer::start+0x1` is no function, and no target
    let e = Env::new(&["thumb"]);
    e.obj("open thumb");
    let at = |rows: Vec<Json>| col(&rows, "value target");
    assert_eq!(
        col(&e.rows("class slots Timer"), "slot target"),
        ["0x0 Timer::start", "0x4 Timer::stop"]
    );
    assert_eq!(
        at(e.rows("mem read Timer::vtable+8 --as ptr -n 2")),
        ["00020135 Timer::start", "0002013b Timer::stop"]
    );
    assert_eq!(
        pick(&e.rows("addr Timer::vtable+0x8")[0], "target"),
        "Timer::start"
    );
    let typed = "mem read Timer::vtable+8 --as 'struct { void *start; void *stop; }'";
    assert_eq!(
        col(&e.rows(typed), "target"),
        ["Timer::start", "Timer::stop"]
    );
    // a write to what such a pointer holds is one to the function
    assert_eq!(
        e.obj("cmt set 0x20135 starts --kind func")["address"],
        "00020134"
    );
    e.ok("sym rename 0x20135 begin");
    assert_eq!(e.rows("fn ls begin")[0]["address"], "00020134");
    e.fails("fn rm 0x20137", 2, &["not its start"]);
    assert_eq!(e.obj("fn rm 0x20135")["address"], "00020134");
}

/// Two source files' classes of one name (each in an anonymous namespace):
/// two classes, the second with IDA's number, and each method the `this` of
/// the one whose vtable holds it.
#[test]
fn two_classes_of_one_name() {
    let e = Env::new(&["twins", "twins.exe"]);
    e.obj("open twins");
    e.obj("open twins.exe --name exe");
    for (db, ns) in [
        ("twins", "`anonymous namespace'"),
        ("exe", "(anonymous namespace)"),
    ] {
        let class = |n: &str| e.obj(&["-d", db, "class", "get", &format!("{ns}::{n}")]);
        assert_eq!(class("Impl")["bases"], json!(["Base"]), "{db}");
        assert_eq!(class("Impl_0")["bases"], json!(["Base", "Other"]), "{db}");
        let slots = |n: &str| e.rows(&["-d", db, "class", "slots", &format!("{ns}::{n}")]);
        assert_eq!(slots("Impl").len(), 1, "{db}");
        assert_eq!(slots("Impl_0").last().unwrap()["base"], "Other", "{db}");
    }
    let ns = "`anonymous namespace'::Impl";
    for (method, class) in [("id", "Impl"), ("id_0", "Impl_0"), ("last", "Impl_0")] {
        let c = e.ok(&["-d", "twins", "dec", &format!("{ns}::{method}")]);
        has(&c, &[&format!("(`anonymous namespace'::{class} *this)")]);
    }
    let fields = |c: &str| {
        col(
            &e.rows(&["-d", "twins", "class", "fields", c]),
            "offset methods",
        )
    };
    assert_eq!(fields(ns), ["0x8 1"]); // n: `Impl::id` alone
    assert!(fields(&format!("{ns}_0")).contains(&"0x18 2".to_string())); // m: `id_0` and `last`
    let vt = &e.rows(&["-d", "twins", "sym", "ls", &format!("{ns}_0::vtable")])[0];
    assert_eq!(vt["mangled"], "_ZTVN12_GLOBAL__N_14ImplE_0");
}
