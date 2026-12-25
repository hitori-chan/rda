"""The database: `info`, and the in-IDA side of `status`."""

import os

import ida_auto
import ida_entry
import ida_funcs
import ida_ida
import ida_loader
import ida_nalt
import ida_name
import ida_typeinf

from . import fmt, ida, keeper, linuxtypes, names, recover
from .registry import command


def import_count() -> int:
    n = [0]

    def cb(ea, name, ordinal):
        n[0] += 1
        return True

    for i in range(ida_nalt.get_import_module_qty()):
        ida_nalt.enum_import_names(i, cb)
    if n[0] == 0:  # an object file or a kext: its imports are the extern segment's names
        for si in ida.segments():
            if si.get_sclass() == "XTRN" and si.get_name() != "EXTERN_CALLS":
                for i in range(ida_name.get_nlist_size()):
                    if si.start_ea <= ida_name.get_nlist_ea(i) < si.end_ea:
                        n[0] += 1
    return n[0]


@command("info")
def info(args: dict) -> dict:
    sha = ida_nalt.retrieve_input_file_sha256()
    rec = recover.recorded()
    d = {
        "database": ida_loader.get_path(ida_loader.PATH_TYPE_IDB),
        "input": ida_nalt.get_input_file_path(),
        "sha256": sha.hex() if sha else None,
        "file_type": ida_loader.get_file_type_name(),
        "processor": ida_ida.inf_get_procname(),
        "bits": 64 if ida_ida.inf_is_64bit() else 32 if ida_ida.inf_is_32bit_exactly() else 16,
        "endian": "big" if ida_ida.inf_is_be() else "little",
        "compiler": ida_typeinf.get_compiler_name(ida_ida.inf_get_cc_id()),
        "imagebase": fmt.addr(ida_nalt.get_imagebase()),
        "min_address": fmt.addr(ida_ida.inf_get_min_ea()),
        "max_address": fmt.addr(ida_ida.inf_get_max_ea()),
        "entry": fmt.addr(ida_ida.inf_get_start_ea()) if ida_ida.inf_get_start_ea() != ida.BADADDR else None,
        "exports": ida_entry.get_entry_qty(),
        "functions": ida_funcs.get_func_qty(),
        "segments": len(ida.segments()),
        "names": ida_name.get_nlist_size(),
        "imports": import_count(),
        "analysis": "complete" if ida_auto.auto_is_ok() else "running",
        "recovered": rec.get("stats") if rec else None,
        "btf": linuxtypes.kernel(),
        "passes_failed": {k: f["why"] for k, f in rec["failed"].items()} if rec.get("failed") else None,
    }
    from . import dsc

    imgs = dsc.images() or ida.images()
    if imgs:  # a cache's: the kernel and its kexts, a dyld shared cache's images
        d["images"] = sorted(imgs)
    if args.get("kernel"):  # `rda export --fresh`'s: which build's that file was
        d["btf_crc"] = linuxtypes.kernel_crc()
    if args.get("shown"):  # `rda open`'s: what the passes found that it prints
        d["shown"] = recover.shown(rec.get("stats") if rec else None)
    if args.get("strings"):
        from .syms import strings

        d["strings"] = sum(1 for _ in strings())
    if d["input"] and not os.path.exists(d["input"]):
        d["input_missing"] = True
    return {"data": fmt.row(d)}


@command("keeper_stop")
def keeper_stop(args: dict) -> dict:
    keeper.stop(args.get("close_saves"), args.get("token"))
    return {"data": keeper.status()}


@command("keeper_leave")
def keeper_leave(args: dict) -> dict:
    """Another IDA process needs the memory: this idle one exits early."""
    keeper.leave()
    return {"data": keeper.status()}


@command("keeper_saved")
def keeper_saved(args: dict) -> dict:
    """rda checked the save it asked for: IDA opens it."""
    keeper.checked()
    keeper.keep_builds()
    return {"data": keeper.status()}


@command("status")
def status(args: dict) -> dict:
    d = {
        "database": ida_loader.get_path(ida_loader.PATH_TYPE_IDB),
        "pid": os.getpid(),
        "analysis": "complete" if ida_auto.auto_is_ok() else "running",
        "functions": ida_funcs.get_func_qty(),
        "keeper": keeper.status(),
        "names_cached": len(names.INDEX.by_name) if names.INDEX.rev >= 0 else 0,
    }
    return {"data": fmt.row(d)}
