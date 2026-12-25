"""IDA helpers on its current API (`getseg`, `get_func`, `idautils.Functions`
and the like are deprecated: IDA warns, once per process)."""

import functools

import ida_bytes
import ida_frame
import ida_funcs
import ida_ida
import ida_idaapi
import ida_idp
import ida_loader
import ida_nalt
import ida_name
import ida_netnode
import ida_range
import ida_segment
import ida_typeinf
import ida_xref
import idc

BADADDR = ida_idaapi.BADADDR


def width() -> int:
    """The pointer size."""
    return 8 if ida_ida.inf_is_64bit() else 4


def code_at(v: int) -> int:
    """The address a pointer's value `v` names: that of Thumb code (32-bit
    ARM) has its lowest bit set."""
    arm = v & 1 and width() == 4 and ida_idp.ph_get_id() == ida_idp.PLFM_ARM
    return v - 1 if arm and ida_bytes.is_code(ida_bytes.get_flags(v - 1)) else v


def word(ea: int) -> int:
    return ida_bytes.get_qword(ea) if width() == 8 else ida_bytes.get_dword(ea)


def seg(ea: int) -> ida_segment.segment_info_t | None:
    """The segment holding `ea`, with its name and class."""
    si = ida_segment.segment_info_t()
    if ida_segment.get_segment_info(si, ea, ida_segment.GSI_NAME | ida_segment.GSI_SCLASS):
        return si
    return None


def segments(image: str | tuple | None = None) -> list:
    """The segments, in address order (`image`: only that image's, in a
    cache's database; several: theirs)."""
    out = []
    for n in range(ida_segment.get_segm_qty()):
        si = ida_segment.segment_info_t()
        if ida_segment.get_segment_info_by_num(si, n, ida_segment.GSI_NAME | ida_segment.GSI_SCLASS):
            if image is None or in_image(si.get_name().split(":", 1)[0] if ":" in si.get_name() else None, image):
                out.append(si)
    return out


def in_image(name: str | None, image: str | tuple | None) -> bool:
    """An image named `name` is `image`, or one of them (None: any)."""
    if image is None:
        return True
    return name in image if isinstance(image, tuple) else name == image


def images() -> list[str]:
    """The images a cache's database has segments of, by name."""
    return sorted({si.get_name().split(":", 1)[0] for si in segments() if ":" in si.get_name()})


def idb_path() -> str:
    """The database file (`.i64`) IDA has open."""
    import ida_loader

    return ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""


def mapped(ea: int) -> bool:
    """`ea` is in the database: in a segment, and in rda's EXTERN_CALLS
    only at a call target there (the rest of such a segment is another
    image's address space, with no bytes)."""
    if not 0 <= ea < 1 << 64:  # 20 digits read as hex: IDA's ea_t can't hold it
        return False
    si = seg(ea)
    if si is None:
        return False
    return si.get_name() != EXTERN_CALLS or ida_bytes.has_name(ida_bytes.get_flags(ea))


EXTERN_CALLS = "EXTERN_CALLS"
"""The segments rda's first recovery pass adds over branch targets the
binary doesn't map (a kext's calls into the kernel)."""


def image(ea: int) -> str | None:
    """The image `ea` is in, in a kernelcache's database: its segments are
    named `bundle:segment.section` (`com.apple.AGXG15C:__TEXT_EXEC.__text`).
    None elsewhere."""
    si = seg(ea)
    name = si.get_name() if si is not None else ""
    return name.split(":", 1)[0] if ":" in name else None


def is_cache() -> bool:
    """The database is a kernelcache's or a dyld shared cache's: its
    segments are named by image (`image`)."""
    return any(":" in si.get_name() for si in segments())


def section(si) -> str:
    """The section a segment holds: `__cstring` for a Mach-O's `__cstring`
    and a kernelcache's `com.apple.kernel:__TEXT.__cstring`; an ELF's
    `.rodata.str1.1` as it is."""
    name = si.get_name().rsplit(":", 1)[-1]
    segment, dot, sect = name.partition(".")
    return sect if dot and segment else name


def foreign(ea: int) -> bool:
    """`ea` is in another image: no segment maps it, or only one of rda's
    EXTERN_CALLS segments does."""
    si = seg(ea)
    return si is None or si.get_name() == EXTERN_CALLS


def is_extern(si) -> bool:
    """An extern segment: imports, or rda's EXTERN_CALLS."""
    return si.get_type() == ida_segment.SEG_XTRN


def is_object_file() -> bool:
    """The input is for a linker, which writes the addresses in its code: to
    what another file has, IDA wrote made-up ones."""
    kind = ida_loader.get_file_type_name()
    return ida_ida.inf_get_filetype() == ida_ida.f_COFF or "(Relocatable)" in kind or "(OBJECT)" in kind


def room(ea: int) -> tuple[int, int] | None:
    """The variable of another file that `ea` is in, in an object file:
    where it starts, and where the next one does. None where it has 8 bytes,
    whatever it is (the `relocs` pass gives it more on AArch64 and RISC-V)."""
    si = seg(ea)
    if si is None or not is_extern(si) or ida_ida.inf_get_filetype() != ida_ida.f_ELF:
        return None
    i = ida_name.get_nlist_idx(ea + 1)
    start = ida_name.get_nlist_ea(i - 1) if i else 0
    end = min(ida_name.get_nlist_ea(i), si.end_ea) if i < ida_name.get_nlist_size() else si.end_ea
    return (start, end) if si.start_ea <= start and end - start > 8 and func_start(start) is None else None


def perms(si) -> str:
    p = si.get_perm()
    if not p:
        return ""
    return (
        ("r" if p & ida_segment.SEGPERM_READ else "-")
        + ("w" if p & ida_segment.SEGPERM_WRITE else "-")
        + ("x" if p & ida_segment.SEGPERM_EXEC else "-")
    )


def is_code_seg(si) -> bool:
    return si.get_type() == ida_segment.SEG_CODE or bool(si.get_perm() & ida_segment.SEGPERM_EXEC)


def refs_to(ea: int, which: int = ida_xref.XREF_NOFLOW):
    """The references to `ea` (`which`: XREF_CODE, XREF_DATA, XREF_ALL), each
    the one xrefblk_t, moved on: keep what it says (`frm`, `type`,
    `iscode`, `user`), not it."""
    x = ida_xref.xrefblk_t()
    ok = x.first_to(ea, which)
    while ok:
        yield x
        ok = x.next_to()


@functools.cache
def _headers() -> tuple[int, int]:
    """Where an ELF's headers are loaded: the file's, and its segments'."""
    base = ida_nalt.get_imagebase()
    if ida_bytes.get_bytes(base, 4) != b"\x7fELF":
        return 0, 0
    wide = ida_bytes.get_byte(base + 4) == 2
    phoff = ida_bytes.get_qword(base + 0x20) if wide else ida_bytes.get_dword(base + 0x1C)
    size, n = (ida_bytes.get_word(base + (0x36 if wide else 0x2A) + i) for i in (0, 2))
    return base, base + phoff + size * n


def in_loader_table(ea: int) -> bool:
    """`ea` is in what tells the system's loader of an ELF's code: its
    headers (a segment's address is its first function's), its dynamic
    symbol table (a symbol's entry). No use of what it refers to."""
    si = seg(ea)
    if si is None or si.get_name() != "LOAD":  # IDA's name for what no section holds
        return False
    start, end = _headers()
    if start <= ea < end:
        return True
    op = ida_nalt.opinfo_t()
    head = ida_bytes.get_item_head(ea)
    flags = ida_bytes.get_flags(head)
    if not ida_bytes.is_struct(flags) or not ida_bytes.get_opinfo(op, head, 0, flags):
        return False
    return (ida_typeinf.get_tid_name(op.tid) or "") in ("Elf32_Sym", "Elf64_Sym")


def refs_from(ea: int, which: int = ida_xref.XREF_NOFLOW):
    """The references from `ea`, as `refs_to` gives them (`to`)."""
    x = ida_xref.xrefblk_t()
    ok = x.first_from(ea, which)
    while ok:
        yield x
        ok = x.next_from()


def tables(ea: int) -> list[tuple[int, int, int]]:
    """The tables the switch that jumps at `ea` reads: where each is, an
    entry's size, how many there are."""
    si = ida_nalt.get_switch_info(ea)
    if si is None:
        return []
    out = [(si.jumps, si.get_jtable_element_size(), si.get_jtable_size())]
    if si.is_indirect():  # a case's number → its entry in the other
        out.append((si.values, si.get_vtable_element_size(), si.get_vtable_size()))
    return out


def frame_vars(f: int) -> list[tuple[int, int]]:
    """The variables IDA has in the stack frame of `f`: where each is, from
    the stack pointer on entry, and its size."""
    fn, t, d = ida_funcs.get_func(f), ida_typeinf.tinfo_t(), ida_typeinf.udt_type_data_t()
    if fn is None or not ida_frame.get_func_frame(t, fn) or not t.get_udt_details(d):
        return []
    entry = ida_frame.frame_off_retaddr(fn)
    return [(m.offset // 8 - entry, m.size // 8) for m in d if not m.is_gap()]


_GOT = (".got", "__got", "__auth_got", "__la_symbol_ptr", "__nl_symbol_ptr", ".idata", ".toc")


def is_got(si) -> bool:
    """Whether a segment holds the addresses code reaches other data by."""
    return section(si).startswith(_GOT)


def pointed(cell: int) -> int | None:
    """The address a cell of the global offset table holds; None: it is no
    such cell, or what it holds is filled in as the program loads."""
    si = seg(cell)
    if si is None or not is_got(si) or not ida_bytes.is_loaded(cell):
        return None
    v = word(cell)
    return v if v and seg(v) is not None else None


def counts_from(ea: int, n: int = 0) -> int | None:
    """The address the offset at `ea` (an instruction's: its operand `n`)
    counts from, if there is one: a literal pool's `g - (. + 8)`."""
    ri = ida_nalt.refinfo_t()
    return ri.base if ida_nalt.get_refinfo(ri, ea, n) and ri.base not in (0, BADADDR) else None


def func_end(f: int) -> int | None:
    """The end of the entry chunk of the function at `f`; None: none starts
    there."""
    fi = ida_funcs.func_entry_info_t()
    return fi.end_ea if ida_funcs.get_func_entry_info(fi, f) and fi.start_ea == f else None


def func_start(ea: int) -> int | None:
    """The entry of the function holding `ea` (in any of its chunks)."""
    s = ida_funcs.get_func_start(ea)
    return None if s == BADADDR else s


def functions(start: int | None = None, end: int | None = None, image: str | None = None):
    """Function entries in address order, within [start, end) (and in
    `image`'s segments)."""
    if image is not None:
        for si in segments(image):
            lo = si.start_ea if start is None else max(start, si.start_ea)
            hi = si.end_ea if end is None else min(end, si.end_ea)
            if lo < hi:
                yield from functions(lo, hi)
        return
    ea = ida_ida.inf_get_min_ea() if start is None else start
    if ida_funcs.get_func_start(ea) != ea:
        ea = ida_funcs.get_next_func_ea(ea)
    while ea != BADADDR and (end is None or ea < end):
        yield ea
        ea = ida_funcs.get_next_func_ea(ea)


def chunks(f: int) -> list[tuple[int, int]]:
    """The function's address ranges [start, end), entry chunk first."""
    rs = ida_range.rangeset_t()
    ida_funcs.get_func_ranges_ea(rs, f)
    out = [(r.start_ea, r.end_ea) for r in rs]
    out.sort(key=lambda r: (r[0] != f and not (r[0] <= f < r[1]), r[0]))
    return out


def holders(ea: int) -> list[int]:
    """The entries of the functions `ea` is in: a tail may be several's."""
    c = ida_funcs.get_fchunk(ea)
    if c is None:
        return []
    if not c.flags & ida_funcs.FUNC_TAIL:
        return [c.start_ea]
    it = ida_funcs.func_parent_iterator_t(c)
    out, ok = [], it.first()
    while ok:
        out.append(it.parent())
        ok = it.next()
    return out or [c.owner]


def func_size(f: int) -> int:
    return sum(e - s for s, e in chunks(f))


def func_flags(f: int) -> int:
    return ida_funcs.get_func_flags(f)


def is_noret(f: int) -> bool:
    return bool(func_flags(f) & ida_funcs.FUNC_NORET)


def is_thunk(f: int) -> bool:
    return bool(func_flags(f) & ida_funcs.FUNC_THUNK)


def thunk_target(f: int) -> int | None:
    """Where the thunk `f` jumps (None: `f` is none, or IDA can't tell)."""
    fi = ida_funcs.func_entry_info_t()
    if not is_thunk(f) or not ida_funcs.get_func_entry_info(fi, f):
        return None
    t = ida_funcs.calc_thunk_function_target(fi)[0]
    return None if t == BADADDR else t


def is_lib(f: int) -> bool:
    return bool(func_flags(f) & ida_funcs.FUNC_LIB)


def heads(start: int, end: int):
    """Item heads in [start, end)."""
    ea = start if ida_bytes.get_item_head(start) == start else ida_bytes.next_head(start, end)
    while ea != BADADDR and ea < end:
        yield ea
        ea = ida_bytes.next_head(ea, end)


def string(ea: int) -> str | None:
    """The whole text of the string literal at `ea`: what its item holds,
    not what lies up to the next NUL (Rust's literals have none between
    them, and idc's length -1 reads through them all)."""
    if not ida_bytes.is_strlit(ida_bytes.get_flags(ea)):
        return None
    s = ida_bytes.get_strlit_contents(ea, ida_bytes.get_item_size(ea), idc.get_str_type(ea))
    if s is None:
        return None
    return s.decode("utf-8", "replace").encode("utf-8", "replace").decode("utf-8")


def string_at(ea: int, cap: int = 60) -> str | None:
    """The text of the string literal at `ea`, cut at `cap` characters."""
    text = string(ea)
    if not text:
        return None
    return text if len(text) <= cap else text[: cap - 1] + "…"


def read(ea: int, n: int) -> bytes | None:
    """The `n` bytes at `ea`: 0xff where the database has none."""
    b = ida_bytes.get_bytes(ea, n)
    return bytes(b) if b is not None else None


def read_loaded(ea: int, n: int) -> bytes | None:
    """The `n` bytes at `ea`, up to the first the database has none of
    (`.bss`, past a segment's end)."""
    got, mask = ida_bytes.get_bytes_and_mask(ea, n) or (b"", b"")
    k = 8 * (len(mask) - len(mask.lstrip(b"\xff")))  # a bit a byte, the lowest first
    while k < n and k >> 3 < len(mask) and mask[k >> 3] >> (k & 7) & 1:
        k += 1
    return got[:k] or None


def loaded(ea: int) -> bool:
    return ida_bytes.is_loaded(ea)


def root_lost() -> bool:
    """The open database has no root node (its input file, processor and
    hashes). The rest of it is there, but what this process saves IDA
    cannot open again ("Database is empty")."""
    import ida_netnode

    return ida_netnode.netnode("Root Node", 0, False).index() == ida_netnode.BADNODE


def node(name: str, create: bool = False) -> ida_netnode.netnode | None:
    """rda's netnode `name` in this database (saved with it, undone with
    it): None when there is none, unless `create`."""
    n = ida_netnode.netnode(name, 0, create)
    return n if create or n != ida_netnode.BADNODE else None
