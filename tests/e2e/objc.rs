//! Objective-C message sends.

use super::*;

#[test]
fn objc_sends() {
    let e = Env::new(&["objc.o"]);
    e.obj("open objc.o");
    // what IDA's loader wrote on a byte in no item is not a person's, by
    // the baseline or by an older rda's, which lacks those
    has(&e.ok("cmt ls --all"), &["<self>"]);
    assert!(e.rows("cmt ls").is_empty());
    let older = "import ida_bytes as ib; b = rda.annot.baseline(); del b['off_items']; \
                 b['cmts'] = {k: c for k, c in b['cmts'].items() if ib.is_head(ib.get_flags(int(k.split(':')[0], 16)))}; \
                 rda.annot._save(b)";
    e.ok(&["py", older]);
    assert!(e.rows("cmt ls").is_empty());
    e.ok("cmt set _objc_msgSend 'the runtime'");
    has(&e.ok("cmt ls"), &["the runtime"]);
    e.ok("cmt rm _objc_msgSend --kind line");
    // a selector's sends in each form: a stub's call (a tail jump), [super
    // save:], objc_msgSend with the selector kept in a register over a loop
    let sends = "loc kind send selector";
    let save = [
        "-[Base saveAll]+0x4 jump stub save:",
        "-[Mesa save:]+0x28 call super save:",
        "_each+0x44 call msgSend save:",
    ];
    assert_eq!(col(&e.rows("find calls save:"), sends), save);
    // a method's calls are its selector's: any receiver's, as a note says;
    // the name as an argument, though it starts with - (an option's too)
    let r = e.run(&["find", "calls", "-[Base save:]"]);
    assert_eq!(col(&jsonl(&r.out), sends), save, "{r:?}");
    has(&r.err, &["the sends of save: to any receiver"]);
    let x = e.rows(&["xref", "to", "-[Base save:]", "-f", "send"]);
    assert_eq!(col(&x, sends), save);
    // a selector without arguments (a stub names it), and a method of a
    // class this database doesn't have
    let reset = ["_each+0x64 call stub reset"];
    assert_eq!(col(&e.rows("find calls reset"), sends), reset);
    assert_eq!(
        col(&e.rows(&["find", "calls", "-[Other reset]"]), sends),
        reset
    );
    e.fails(
        "find calls sav:",
        1,
        &["no selector sav:", "did you mean save:"],
    );
    // a method's callers: its selector's senders but itself (its [super
    // save:]), and theirs (-[Base saveAll] is sent by nothing here)
    let cg = e.rows(&["cg", "callers", "-[Mesa save:]", "--depth", "2"]);
    assert_eq!(
        col(&cg, "name send depth"),
        ["-[Base saveAll] stub 1", "_each msgSend 1"]
    );
    assert_eq!(
        col(&e.rows("cg callers reset"), "name send"),
        ["_each stub"]
    );
    // --args: the receiver and the selector are the first two
    let a = e.rows("find calls save: --args -f 'send = msgSend'");
    assert_eq!(pick(&a[0], "arg1"), "`sel_save:`");
    has(
        &e.ok(&["dec", "-[Mesa save:]", "--grep", "Super2"]),
        &["objc_msgSendSuper2("],
    );

    // an import's address holds no data: xref to it reads no computed
    // accesses (in a large binary their note named 256 functions it read)
    assert_eq!(
        col(&e.rows("xref to _objc_msgSend"), "loc kind"),
        ["_each+0x44 call"]
    );
    let wanted = r#"py "import importlib; m = lambda n: importlib.import_module(rda.__name__ + '.' + n); m('addrs').wanted(m('names').by_name('_objc_msgSend')[0])""#;
    assert_eq!(e.ok(wanted).trim(), "false");
}

#[test]
fn objc_outlined_super() {
    // [super post] the compiler outlined into one function, which sets
    // the selector and jumps to objc_msgSendSuper2: its callers are the
    // super sends
    let e = Env::new(&["objc_outlined.o"]);
    e.obj("open objc_outlined.o");
    let posts = [
        "-[Post1 post]+0x14 call super",
        "-[Post2 post]+0x14 call super",
        "-[Post3 post]+0x14 call super",
    ];
    assert_eq!(col(&e.rows("find calls post"), "loc kind send"), posts);
    assert_eq!(
        col(&e.rows(&["cg", "callers", "-[Base post]"]), "name send"),
        [
            "-[Post1 post] super",
            "-[Post2 post] super",
            "-[Post3 post] super"
        ]
    );
}

/// A cache laid out as Apple's: the header (its address, the table's
/// offset), the file with the shared data (a link to it, `.26.….whole`) and
/// its stand-in, where IDA has libobjc's `__OBJC_RO` without its bytes; an image with a pointer into
/// it, code that takes an address there, and two relative method lists.
const SHARED: &str = r#"
import struct, os, ida_segment, ida_loader, ida_bytes
D = rda.dsc
BASE, FILE, RO = 0x180000000, 0x1F0000000, 0x1F0002C08
top = os.path.join(os.getcwd(), "cache")
head = bytearray(0x1000)
struct.pack_into("<II", head, 0x10, 0x238, 1)
struct.pack_into("<QQQ", head, 0x238, BASE, 0x1000, 0)
struct.pack_into("<QQ", head, 0x1D0, FILE + 0x2B80 - BASE, 0x88)
open(top, "wb").write(head)
data = bytearray(b"".join(bytes([i]) * 0xFFF + b"\0" for i in range(1, 65)))
data[0x8FF0:0x9010] = b"s" * 0x1F + b"\0"  # a string over two pages
struct.pack_into("<II6q", data, 0x2B80, 4, 6, 0, 0, 0, 0, 0, FILE + 0xA000 - BASE)
whole = bytearray(0x4000)
struct.pack_into("<II", whole, 0x10, 0x238, 2)
struct.pack_into("<QQQ", whole, 0x238, FILE - 0x4000, 0x4000, 0)
struct.pack_into("<QQQ", whole, 0x258, FILE, len(data), 0x4000)
whole[0x58:0x68] = b"one build's uuid"
open("shared-data", "wb").write(whole + data)
os.symlink(os.path.abspath("shared-data"), top + ".26.dyldreadonly.whole")
open(top + ".26.dyldreadonly", "wb").write(whole)

def segment(ea, content, name, cls, perm):
    ida_segment.add_segm(0, ea, ea + (content if isinstance(content, int) else len(content)), name, cls)
    ida_segment.getseg(ea).perm = perm
    if not isinstance(content, int):
        ida_loader.mem2base(content, ea, -1)

page = lambda n: FILE + n * 0x1000
adrp = lambda at, to: 0x90000000 | ((to >> 12) - (at >> 12) & 3) << 29 | ((to >> 12) - (at >> 12) >> 2 & 0x7FFFF) << 5
code = 0x190000000
segment(code, struct.pack("<3I", 0xD503201F, adrp(code, page(5)), 0xD65F03C0), "X:__TEXT.__text", "CODE", 5)
segment(code + 0x1000, struct.pack("<QQ", page(8) + 0xFF8, 0x1234), "X:__DATA.__objc_selrefs", "DATA", 6)
lists = struct.pack("<II3i", 0x4000000C, 1, 0x1010, 0, 0) + b"\0" * 4
lists += struct.pack("<II3i", 0xC, 1, 0x20, 0, 0) + b"\0" * 4  # its strings are in the image
lists += struct.pack("<II3i", 0xE000000F, 1, 0x1010, 0x6010, 0)  # both in the shared data
segment(code + 0x2000, lists, "X:__TEXT.__objc_methlist", "CONST", 4)
segment(RO, page(60) - RO, "libobjc.A:__OBJC_RO", "CONST", 4)
segment(page(61), 0x1800, "Y:__FONT_DATA", "CONST", 4)
class Svc:
    get_images_count = lambda self: 1
    get_input_file_path = lambda self: top
D._svc = Svc
added = D.fill(D._shared())
have = lambda: [n for n in range(64) if ida_bytes.is_loaded(max(page(n), RO)) and page(n + 1) > RO]
"#;

#[test]
fn the_shared_data_an_image_refers_to_is_read() {
    let e = Env::new(&["objc.o"]);
    e.obj("open objc.o");
    let f = e.dir.path().join("shared.py");
    std::fs::write(
        &f,
        format!(
            "{SHARED}[added, have(), ida_bytes.get_bytes(page(5), 2).hex(), D.fill(D._shared())]"
        ),
    )
    .unwrap();
    // the code's page, the pointer's and the next (its string goes on), the
    // selector's, its types', and an image's own segment whole; each once
    let o = e.ok(&["py", "-F", f.to_str().unwrap()]);
    let v: Json = serde_json::from_str(o.trim()).unwrap();
    assert_eq!(
        v,
        serde_json::json!([5 * 0x1000 + 0x1800, [5, 8, 9, 11, 16, 61, 62], "0606", 0])
    );
    // a read of another page gets it, and the next when it goes that far
    let o = e.obj("mem read 0x1f0020ffe 4");
    assert_eq!(o["hex"], "21002222");
    let o = e.ok("py 'import ida_bytes; [ida_bytes.is_loaded(0x1f0000000 + n * 0x1000) for n in (0x1f, 0x20, 0x21, 0x22)]'");
    assert_eq!(o.trim(), "[false,true,true,false]");
    // what is searched has it from then on
    let zeros = "find str 000000000000";
    assert!(e.run(zeros).out.is_empty());
    e.obj("mem read 0x1f002f010 16");
    assert!(!e.rows(zeros).is_empty());
    // values past 64 KB
    let o = e.rows("mem read 0x1f0020ff8 --as u32 -n 20000");
    assert_eq!(o.len(), 20000);
    // another build's file in its place, or none: said, not read; what the
    // database has already is there
    let data = e.work().join("shared-data");
    let mut other = std::fs::read(&data).unwrap();
    other[0x58] ^= 1;
    std::fs::write(&data, other).unwrap();
    let page = "mem read 0x1f003a000 4";
    has(&e.run(page).err, &["shared-data is of another build now"]);
    std::fs::remove_file(&data).unwrap();
    let o = e.run(page);
    assert_eq!(o.code, 1, "{o:?}");
    has(
        &o.err,
        &["shared-data is gone", "tip: put the dyld shared cache"],
    );
    assert_eq!(e.obj("mem read 0x1f0020ffe 4")["hex"], "21002222");
}
