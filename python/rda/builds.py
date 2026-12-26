"""The side of `diff prog`, `diff addr` and `export --for` in IDA, where
two builds of a program are compared. `fingerprints` writes what the
binary matches functions by (`rda_common::matching`, whose
fingerprint.rs has the format). An address goes to another build's
database in two steps: `places` says here what each is and what refers to
it, `placed` finds it there from what was matched."""

import array
import base64
import json
import struct
import uuid
import zlib
from typing import NamedTuple

import ida_allins
import ida_bytes
import ida_fixup
import ida_ida
import ida_idp
import ida_loader
import ida_name
import ida_segregs
import ida_ua
import ida_xref

from . import classes, ctx, err, fmt, funcs, hooks, ida, imports, keeper, names, persist, target
from .registry import command

_process = uuid.uuid4().hex[:12]  # whose count of changes `revision` gives
_REFS = 64  # the references to a place that say where it went
_M64 = (1 << 64) - 1
_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"
_CELLS = 1 << 20  # bytes of data read at once
_LOW = 0x10000  # a program linked below runs anywhere, or its numbers can't be told from addresses
_SHOWN, _IMM = 1, 2  # a number IDA shows as an offset; one the instruction moves or compares
_SCALED = 3  # x86's `[RAX*8+16]`, no base: a table's address, or a mere number
_AUX_LARGE, _AUX_SHORT = 0x20, 0x40  # x86's `auxpref`: the size of a displacement
_AUX_COND = 1  # ARM's: it sets the flags
_TLS = (33, 34)  # `segpref` of FS and GS: an offset from the thread's own
_LITERAL = {
    ida_allins.ARM_ldr,
    ida_allins.ARM_ldrpc,
    ida_allins.ARM_ldrd,
    ida_allins.ARM_vldr,
    ida_allins.ARM_fldd,
    ida_allins.ARM_flds,
}


class _Masked:
    """Instructions as another build of the same code has them: hashed with
    what a link places masked, and all else they say in. A number is an
    address when the instruction refers to it (IDA shows some plain
    numbers as offsets in one build and not the other, so what it shows
    isn't enough), or when it is one of a program linked at high addresses.
    So is the part of one that completes the address the instruction refers
    to (`LDR X0, [X8,#0x18]` after an `ADRP`)."""

    def __init__(self):
        self._insn = ida_ua.insn_t()
        self._forms: dict = {}  # an encoding, as IDA shows its operands: its parts
        self._hashes: dict = {}  # that, and the operands masked: the hashes
        cpu = ida_idp.ph_get_id()
        self._x86, self._arm = cpu == ida_idp.PLFM_386, cpu == ida_idp.PLFM_ARM
        self._a64 = self._arm and ida.width() == 8
        self._thumb = ida_idp.str2reg("T") if self._arm and not self._a64 else -1
        self._pages = {ida_allins.ARM_adr, ida_allins.ARM_adrp, ida_allins.ARM_adrl} if self._arm else set()
        self._high = ida_ida.inf_get_min_ea() >= _LOW

    def __call__(self, ea: int, raw: bytes, flags: int, refs: list) -> tuple[int, int, int] | None:
        """`ea`'s hashes: all of it but addresses; without the number it
        moves into a register or memory either; its mnemonic and its
        operands' kinds. None: no instruction. `refs`: what it refers to."""
        thumb = self._thumb >= 0 and ida_segregs.get_sreg(ea, self._thumb) == 1
        key = (raw, flags >> 20, thumb)  # the operands' types, above the byte and its class
        form = self._forms.get(key)
        if form is None:
            form = self._forms[key] = self._form(ea, raw, flags, thumb)
        if form is None:
            return None
        masked = value = None
        if refs:
            masked = tuple(i for i, v, shown in form.numbers if self._placed(ea, len(raw), v, shown, refs))
            value = self._literal(ea, refs) if form.literal else None
        got = self._hashes.get((key, masked, value))
        if got is None:
            exact = [_address(p) if masked and i in masked else p for i, p in enumerate(form.parts)]
            loose = exact
            if form.moves:
                loose = [
                    exact[0],
                    *((p[0], "number") if p[0] == ida_ua.o_imm and p[1] != "addr" else p for p in exact[1:]),
                ]
            if form.whole and not masked:
                same = loose == exact
                exact = [raw]
                loose = exact if same else loose
            got = self._hashes[key, masked, value] = (_hash([*exact, value]), _hash(loose), form.shape)
        return got

    def _form(self, ea: int, raw: bytes, flags: int, thumb: bool) -> "_Form | None":
        insn = self._insn
        if not ida_ua.decode_insn(insn, ea):
            return None
        aux, cond = insn.auxpref, insn.segpref
        if self._x86:
            aux &= ~(_AUX_LARGE | _AUX_SHORT)  # how far a jump's target is
        elif thumb:
            aux &= ~_AUX_COND
            if not _own_condition(raw):
                cond = 0  # said by the `IT` before it, and by nothing in its bytes
        head = (insn.itype, aux, cond, insn.insnpref)
        parts, numbers, kinds, whole, literal = [head], [], [insn.itype], not self._x86, False
        for i in range(8):
            o = insn.ops[i]
            if o.type == ida_ua.o_void:
                break
            kinds.append((o.type, o.dtype))
            # x86's `specval` has a segment's selector below its register, as this database numbers them
            spec = o.specval >> 16 if self._x86 else o.specval
            more = (o.dtype, o.reg, spec, o.specflag1, o.specflag2, o.specflag3, o.specflag4)
            part = (o.type, o.value, o.addr, *more)
            shown = _SHOWN if ida_bytes.is_off(flags, i) else 0
            if shown and o.type == ida_ua.o_imm:
                shown = _IMM
            elif self._x86 and o.type == ida_ua.o_mem and o.specflag1:
                shown = _SCALED
            if o.type in (ida_ua.o_near, ida_ua.o_far):
                part, whole = (o.type, "addr"), False
            elif o.type == ida_ua.o_mem and shown != _SCALED and not (self._x86 and cond in _TLS):
                part, whole = (o.type, "addr", *more), False
                literal |= self._arm and insn.itype in _LITERAL
            elif o.type in (ida_ua.o_imm, ida_ua.o_displ, ida_ua.o_mem):
                v = o.value if o.type == ida_ua.o_imm else o.addr
                if (o.type == ida_ua.o_imm and insn.itype in self._pages) or (
                    self._high and v >= _LOW and ida.mapped(v)
                ):
                    part, whole = _address(part), False
                else:
                    numbers.append((len(parts), v, shown))
            parts.append(part)
        mnemonic = (insn.get_canon_mnem() or "").lower()
        moves = mnemonic.startswith("mov") or mnemonic in ("li", "lis", "lui")
        # a discriminator (`MOVK X17,#0xB2C6,LSL#48`) names the method called: no mere number
        if insn.itype == ida_allins.ARM_movk and self._arm and 48 in (insn.ops[1].specval, insn.ops[2].value):
            moves = False
        return _Form(parts, tuple(numbers), moves, _hash(kinds) & 0xFFFF, whole, literal)

    def _placed(self, ea: int, size: int, v: int, shown: int, refs: list) -> bool:
        """The number `v` of the instruction at `ea` is an address, or a
        part of one. `shown`: how IDA shows it."""
        if self._a64 and any((to - v) & 0xFFF == 0 for to in refs):
            return True
        if self._x86 and not self._high and (shown == _SCALED or (shown == _IMM and ida.width() == 8)):
            # code that runs anywhere has none but where a relocation says so
            return ida_fixup.contains_fixups(ea, size)
        return shown in (_SHOWN, _IMM) or (self._high and v in refs)

    def _literal(self, ea: int, refs: list) -> int | None:
        """The number an ARM instruction loads from beside the code (`LDR
        R0, =0x12345678`); None: it is an address."""
        insn = self._insn
        if not ida_ua.decode_insn(insn, ea):
            return None
        for o in insn.ops:
            if o.type != ida_ua.o_mem:
                continue
            size = ida_ua.get_dtype_size(o.dtype)
            si = ida.seg(o.addr)
            if size not in (4, 8) or si is None or not ida.is_code_seg(si):
                return None
            v = ida_bytes.get_qword(o.addr) if size == 8 else ida_bytes.get_dword(o.addr)
            f = ida_bytes.get_flags(o.addr)
            if ida_bytes.is_off0(f) or v in refs or v & ~1 in refs or (self._high and v >= _LOW and ida.mapped(v)):
                return None
            return v
        return None


class _Form(NamedTuple):
    """One encoding: its operands, those that are addresses in every place
    masked, after what else it says; the numbers that are one where
    `_placed` says so (operand, number, how IDA shows it); whether it moves
    a number; its shape; whether its bytes say it all; whether it loads
    from beside the code."""

    parts: list
    numbers: tuple
    moves: bool
    shape: int
    whole: bool
    literal: bool


def _own_condition(raw: bytes) -> bool:
    """A Thumb branch that has its condition in its bytes (`BNE`)."""
    if len(raw) == 2:
        return raw[1] >> 4 == 0xD
    return raw[1] >> 3 == 0x1E and raw[3] & 0xD0 == 0x80


def _address(part: tuple) -> tuple:
    return (part[0], "addr", *part[3:])


def _hash(v) -> int:
    return zlib.crc32(repr(v).encode())


def _mix(h: int, v: int) -> int:
    h = ((h ^ v) * 0x9E3779B97F4A7C15) & _M64
    return h ^ (h >> 29)


class _Reading:
    """A database's fingerprint, read a slice at a time. `images`: only
    those images' functions, of a cache's database."""

    def __init__(self, images: list[str]):
        self.id, self.asked, self.revision = uuid.uuid4().hex[:12], images, hooks.revision()
        self.images = set(images) if images and ida.is_cache() else None
        self.functions = [
            f
            for f in ida.functions()
            if not ida.foreign(f) and not ida.is_extern(ida.seg(f)) and (not self.images or ida.image(f) in self.images)
        ]
        self.entries = set(self.functions)
        self.base = ida_ida.inf_get_min_ea()
        self.done = 0
        self.out: list[dict] = []
        self.data: dict[int, list] = {}  # what the code refers to but functions
        self.masked: _Masked | None = _Masked()
        self.xref = ida_xref.xrefblk_t()

    def step(self, over) -> bool:
        """More functions, until `over()`; True: all are read."""
        while self.done < len(self.functions):
            f = self.functions[self.done]
            if ida.func_start(f) == f:  # still
                self.out.append(self._function(f))
            self.done += 1
            if over():
                break
        if self.done < len(self.functions):
            return False
        self.masked = None  # as large as the rest, and read out
        return True

    def _function(self, f: int) -> dict:
        o = {"at": f - self.base, "name": funcs.name(f)}
        if self.images or ida.image(f):
            o["image"] = ida.image(f)
        if (to := imports.imported(f)) is not None:
            o["import"] = _symbols(to)[0] if names.has_symbol(to) else names.raw(to)
            return o
        if symbols := _symbols(f):
            o["symbols"] = symbols
        chunks = ida.chunks(f)
        runs, sizes, refs, jumps, index = [], [], [], [], {}
        code = bytearray()
        hash_ = loose = 0
        expected = None
        for start, end in chunks:
            text = ida_bytes.get_bytes(start, end - start) or b""
            for ea in ida.heads(start, end):
                flags = ida_bytes.get_flags(ea)
                if not ida_bytes.is_code(flags):
                    continue
                size = ida_bytes.get_item_size(ea)
                to = self._refs(ea)
                got = self.masked(ea, text[ea - start : ea - start + size], flags, to)
                if got is None:
                    continue
                if ea != expected:
                    runs.append([ea - self.base, 0])
                runs[-1][1] += 1
                expected = ea + size
                sizes.append(size)
                i = index[ea] = len(index)
                code += struct.pack("<IH", got[0], got[2])
                hash_, loose = _mix(hash_, got[0]), _mix(loose, got[1])
                last = None
                for t in to:
                    if t != f and any(s <= t < e for s, e in chunks):
                        jumps.append((i, t))
                    elif t != last:
                        refs.append(f"{i:x}:{(t - self.base) & _M64:x}")
                        if t not in self.entries and t not in self.data:
                            self.data[t] = self._datum(t)
                        last = t
        for i, t in jumps:
            v = i << 32 | index.get(t, 0xFFFFFFFF)
            hash_, loose = _mix(hash_, v), _mix(loose, v)
        if not index:
            return o
        o["chunks"] = " ".join(f"{at:x}:{n}" for at, n in runs)
        if min(sizes) == max(sizes):
            o["size"] = sizes[0]
        else:
            o["sizes"] = "".join(_DIGITS[min(n, 35)] for n in sizes)
        o.update(code=base64.b64encode(code).decode(), hash=f"{hash_:x}", loose=f"{loose:x}")
        if refs:
            o["refs"] = " ".join(refs)
        return o

    def _refs(self, ea: int) -> list[int]:
        """What the instruction refers to, but the next one, in the order of
        `_refs`; no member of a structure."""
        x = self.xref
        if not x.first_from(ea, ida_xref.XREF_NOFLOW):
            return []
        out = [(x.type, x.to)]
        while x.next_from():
            out.append((x.type, x.to))
        if len(out) > 1:
            out.sort()
        return [t for _, t in out if ida.mapped(t)]

    def _datum(self, ea: int) -> list:
        """[address, its symbols, a hash of the text there]."""
        at, symbols, text = ea - self.base, _symbols(ea), ida.string(ea)
        if text and len(text) >= 4:
            return [at, symbols, zlib.crc32(text[:80].encode())]
        return [at, symbols] if symbols else [at]

    def document(self) -> dict:
        """The whole of it, as `Program::read` takes it."""
        return {
            "program": "",
            "sha256": "",
            "base": hex(self.base),
            "prefix": "",
            "functions": self.out,
            "data": list(self.data.values()),
            "pointers": self._pointers(),
            "vtables": self._vtables(),
            **self._imports(),
        }

    def _segments(self):
        for si in ida.segments():
            if not self.images or ida.image(si.start_ea) in self.images:
                yield si

    def _pointers(self) -> str:
        """The function pointers the data holds: `cell:function`."""
        out = []
        w = ida.width()
        big = ida_ida.inf_is_be()
        entries = self.entries
        if w == 4:  # Thumb's have bit 0 set
            entries = {e | t for e in entries for t in (0, 1)}
        for si in self._segments():
            if ida.is_extern(si) or ida.is_code_seg(si):
                continue
            start = (si.start_ea + w - 1) // w * w
            for at in range(start, si.end_ea - w + 1, _CELLS):
                b = ida_bytes.get_bytes(at, min(_CELLS, (si.end_ea - at) // w * w)) or b""
                cells = array.array("Q" if w == 8 else "I", b[: len(b) // w * w])
                if big:
                    cells.byteswap()
                for i, v in enumerate(cells):
                    if v in entries:
                        f = v if v in self.entries else v - 1
                        out.append(f"{at + i * w - self.base:x}:{f - self.base:x}")
        return " ".join(out)

    def _vtables(self) -> list[dict]:
        """Each vtable's class, and its slots: `function/discriminator`, or
        `-` for none of the functions here. The discriminator is the
        authenticated pointer's diversity as linked, the hash of the
        method's mangled name as first declared, which stays when the slot
        moves."""
        out = []
        m = classes.current()
        for vt in m.vtables:
            if self.images and ida.image(vt.point) not in self.images:
                continue
            slots = []
            for e in vt.entries:
                if e.target not in self.entries:
                    slots.append("-")
                    continue
                k = m.discriminators.get(e.cell)
                slots.append(f"{e.target - self.base:x}" + ("" if k is None else f"/{k:x}"))
            out.append({"class": vt.cls + (str(vt.offset) if vt.offset else ""), "slots": " ".join(slots)})
        return out

    def _imports(self) -> dict:
        """The imports, and those of the images left out."""
        ours, elsewhere = {}, set()
        for si in ida.segments():
            if not ida.is_extern(si) or si.get_name() == ida.EXTERN_CALLS:
                continue
            mine = not self.images or ida.image(si.start_ea) in self.images
            for ea in ida.heads(si.start_ea, si.end_ea):
                if not names.has_symbol(ea):
                    continue
                symbol = _symbols(ea)[0]
                if mine:
                    ours[symbol] = [symbol, names.display(symbol), ea - self.base, *filter(None, [ida.image(ea)])]
                else:
                    elsewhere.add(symbol)
        return {
            "imports": [ours[s] for s in sorted(ours)],
            "elsewhere": sorted(elsewhere),
        }


def _symbols(ea: int) -> list[str]:
    """The symbol at `ea` as the file has it: without the number IDA adds
    to one of several alike."""
    return [names.undeduplicated(names.raw(ea))] if names.has_symbol(ea) else []


_readings: list[_Reading] = []  # the last few, for the next command that asks for the same


@command("fingerprints")
def fingerprints(args: dict) -> dict:
    """Reads what tells each function (`images`: of those of a cache's
    database) from the others, and keeps it in this process: a command
    stopped halfway goes on from there. `of`: which it is, for
    `fingerprints_out`."""
    images = sorted(args.get("images") or [])
    r = next((r for r in _readings if r.id == args.get("of")), None)  # its next slice, whatever changed since
    if r is None:
        r = next((r for r in _readings if (r.asked, r.revision) == (images, hooks.revision())), None)
    if r is None:
        r = _Reading(images)
        _readings[:] = [*_readings[-1:], r]
    if not r.step(ctx.current().over):
        return {
            "continue": {"of": r.id},
            "progress": f"reading the code: {r.done} of {len(r.functions)} functions",
        }
    return {"data": {"of": r.id, "functions": len(r.out)}}


@command("fingerprints_out")
def fingerprints_out(args: dict) -> dict:
    """Writes the fingerprint `of` to `path`."""
    r = next((r for r in _readings if r.id == args["of"]), None)
    if r is None:
        raise err.Err("gone", "other commands compared this database meanwhile", "run the command again")
    with open(args["path"], "w") as f:
        f.write(json.dumps(r.document(), separators=(",", ":")))  # `dump` encodes in Python, 40 times slower
    return {"data": {"path": args["path"]}}


@command("revision")
def revision(args: dict) -> dict:
    """What tells this database's functions, code and names from another
    state's: its save, while the database in memory is that save; else
    this process's count of their changes. `count`: that count, which a
    save leaves as it is."""
    count = [_process, hooks.revision()]
    saved = keeper.on_disk()
    state = persist.stamp(ida_loader.get_path(ida_loader.PATH_TYPE_IDB)) if saved else count
    return {"data": {"state": state, "count": count}}


def _refs(ea: int) -> list[tuple[int, int]]:
    """What an instruction refers to, but the next one: (type, address)."""
    out = []
    for x in ida.refs_from(ea):
        out.append((x.type, x.to))
    return sorted(out)


def _given(ea: int) -> str | None:
    """The name at `ea` when both builds may have it: a symbol's, not one
    made from an address."""
    return ida_name.get_ea_name(ea) if names.has_symbol(ea) else None


@command("places")
def places(args: dict) -> dict:
    """`targets`: each address's `loc`; the function holding it (`func`);
    of one that isn't in a function's middle, the symbol it is at or
    inside (`name`, `off`) and the code that refers to it or its item:
    [instruction, which of its references, how far past it]."""
    out = []
    for t in args["targets"]:
        try:
            ea = target.must_map(target.resolve(t), t)
        except err.Err as e:
            out.append(fmt.row({"input": t, "error": e.msg}))
            continue
        f = ida.func_start(ea)
        row = {
            "input": t,
            "address": fmt.addr(ea),
            "loc": names.loc(ea),
            "image": ida.image(ea),
            "func": fmt.addr(f) if f is not None else None,
        }
        if f is None or f == ea:
            head = ida_bytes.get_item_head(ea)
            for at in dict.fromkeys((ea, head)):
                if name := _given(at):
                    row.update(name=name, off=ea - at)
                    break
            refs = []
            x = ida_xref.xrefblk_t()
            for at in dict.fromkeys((ea, head)):
                ok = x.first_to(at, ida_xref.XREF_NOFLOW)
                while ok and len(refs) < _REFS:
                    if ida.func_start(x.frm) is not None:
                        refs.append([x.frm, _refs(x.frm).index((x.type, at)), ea - at])
                    ok = x.next_to()
            row["refs"] = refs
        out.append(fmt.row(row))
    return {"rows": out, "total": len(out)}


@command("placed")
def placed(args: dict) -> dict:
    """`places`, each found in this database: `address` as given (a
    function's or an instruction's match), else by `name`, else where the
    matched code (`refs`: [instruction here, which reference, how far
    past]) refers to, when more than half of it agrees (`share`)."""
    out = []
    for p in args["places"]:
        ea, how, share = p.get("address"), None, None
        if ea is None and p.get("name"):
            ea = ida_name.get_name_ea(ida.BADADDR, p["name"])
            ea = ea + p.get("off", 0) if ea != ida.BADADDR else None
            how = "name" if ea is not None else None
        if ea is None and p.get("refs"):
            votes: dict = {}
            for insn, i, off in p["refs"]:
                to = _refs(insn)
                if i < len(to):
                    votes[to[i][1] + off] = votes.get(to[i][1] + off, 0) + 1
            best = max(votes, key=votes.get, default=None)
            if best is not None and votes[best] * 2 > len(p["refs"]):
                ea, how, share = best, "refs", round(votes[best] / len(p["refs"]), 3)
        if ea is None or not ida.mapped(ea):
            out.append({})
            continue
        out.append(fmt.row({"address": fmt.addr(ea), "loc": names.loc(ea), "how": how, "share": share}))
    return {"rows": out, "total": len(out)}
