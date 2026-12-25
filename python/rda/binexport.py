"""The side of `diff prog` and `diff addr` in IDA. The database is exported
for BinDiff by Google's BinExport plugin (`binexport12_ida.so`, built
against IDA 9.5's SDK), loaded by path: it needn't be among the user's
plugins. An address goes to another build's database in two steps:
`places` says here what each is and what refers to it, `placed` finds it
there from what BinDiff matched."""

import hashlib
import json
import os
import uuid
import zlib

import ida_bytes
import ida_expr
import ida_idaapi
import ida_loader
import ida_name
import ida_ua
import ida_xref

from . import err, fmt, hooks, ida, keeper, names, persist, target
from .registry import command

_loaded = []
_process = uuid.uuid4().hex[:12]  # whose count of changes `revision` gives
_REFS = 64  # the references to a place that say where it went


def idc(s: str) -> str:
    """`s` as a string of IDC, which has no `\\u00e9`."""
    return json.dumps(s, ensure_ascii=False)


@command("binexport")
def binexport(args: dict) -> dict:
    out, plugin = args["path"], args["plugin"]
    if not _loaded:
        if not os.path.isfile(plugin):
            raise err.Err(
                "no_binexport",
                f"no BinExport plugin at {plugin}",
                "build BinExport for IDA 9.5 (github.com/google/binexport), then `rda cfg set diff.binexport PATH`",
            )
        if not ida_loader.load_plugin(plugin):
            raise err.Err("no_binexport", f"IDA could not load {plugin} (built for another IDA?)")
        _loaded.append(plugin)
    if os.path.exists(out):
        os.remove(out)
    rv = ida_expr.idc_value_t()
    failed = ida_expr.eval_idc_expr(rv, ida_idaapi.BADADDR, f"BinExportBinary({idc(out)})")
    if failed or not os.path.isfile(out):
        raise err.Err("binexport", f"BinExport wrote nothing to {out}" + (f": {failed}" if failed else ""))
    return {"data": {"path": out, "size": os.path.getsize(out)}}


def _code(f: int):
    """Each instruction of `f`, by address: what it is with addresses
    masked (a call's target, a global's, an offset), and that with the
    number it moves into a register masked too."""
    insn = ida_ua.insn_t()
    for s, e in sorted(ida.chunks(f)):
        for ea in ida.heads(s, e):
            if not ida_ua.decode_insn(insn, ea):
                continue
            fl = ida_bytes.get_flags(ea)
            parts, loose = [insn.itype], [insn.itype]
            moves = None
            for i in range(8):
                o = insn.ops[i]
                if o.type == ida_ua.o_void:
                    break
                if o.type == ida_ua.o_imm:
                    # IDA marks some numbers passed as a pointer (`MOV W0, #2`)
                    # as offsets, in one build and not the other
                    address = ida.mapped(o.value) or (
                        ida_bytes.is_off(fl, i) and any(ida.mapped(x.to) for x in ida.refs_from(ea))
                    )
                else:
                    address = ida_bytes.is_off(fl, i) or o.type in (ida_ua.o_near, ida_ua.o_far, ida_ua.o_mem)
                part = (o.type, "addr") if address else (o.type, o.reg, o.value, o.addr, o.phrase, o.specval)
                parts.append(part)
                if o.type == ida_ua.o_imm and not address:
                    if moves is None:
                        moves = (insn.get_canon_mnem() or "").lower().startswith("mov")
                    part = (o.type, "number") if moves else part
                loose.append(part)
            yield ea, repr(parts).encode(), repr(loose).encode()


@command("fn_hashes")
def fn_hashes(args: dict) -> dict:
    """For `diff prog`: each function's code as a hash, addresses masked,
    so two builds of the same code hash alike and a changed constant
    doesn't (BinDiff's similarity reads only the instructions' kinds); and
    one that does when only numbers moved into registers changed (a source
    line's, in a panic or a log)."""
    out = {}
    for a in args.get("addrs") or []:
        f = int(a, 16)
        if ida.func_start(f) != f:
            continue
        exact, loose = hashlib.blake2b(digest_size=8), hashlib.blake2b(digest_size=8)
        for _, code, without in _code(f):
            exact.update(code)
            loose.update(without)
        out[a] = [exact.hexdigest(), loose.hexdigest()]
    return {"data": out}


@command("fn_code")
def fn_code(args: dict) -> dict:
    """Each function's instructions, [address, hash], to pair them with
    its other build's."""
    return {"data": [[[ea, zlib.crc32(code)] for ea, code, _ in _code(f)] for f in args["of"]]}


@command("fn_symbols")
def fn_symbols(args: dict) -> dict:
    """[address, symbol] of the functions that have one, as the file has it:
    without the number IDA adds to one of several alike."""
    return {"data": [[f, names.undeduplicated(names.raw(f))] for f in ida.functions() if names.has_symbol(f)]}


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
            ea = ida_name.get_name_ea(ida_idaapi.BADADDR, p["name"])
            ea = ea + p.get("off", 0) if ea != ida_idaapi.BADADDR else None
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
