"""Kernelcaches: kexts loaded into a database of the kernel alone (`rda
open KC --kext BUNDLE`). IDA 9.5's Mach-O loader hands a kernelcache to
its kcu plugin, which loads the kernel alone, other kexts on demand
(`ida_kcu`, about a second each). Each kext's segments are named
`bundle:segment.section` (`com.apple.AGXG15C:__TEXT_EXEC.__text`): an
address's image is the name's part before the colon."""

import ida_kcu
import ida_segment

from . import annot, err, ida, recover
from .registry import command


def unloaded(ea: int) -> str | None:
    """The kext of the database's kernelcache that holds `ea` when the
    database didn't load it, else None."""
    svc = ida_kcu.get_kcu_svc()
    if svc is None or not svc.get_kcs_count():
        return None
    info = svc.locate_address(ea)
    if not info.valid() or not info.kext.is_valid() or svc.is_kext_loaded(info.kext):
        return None
    return svc.get_kext_name(info.kext) or None


def load(bundle: str) -> int:
    """Add kext `bundle` of the database's kernelcache; its segments."""
    svc = ida_kcu.get_kcu_svc()
    if svc is None or not svc.get_kcs_count():
        raise err.Err(
            "kc_load",
            "IDA's kcu plugin did not load this kernelcache: it cannot add kexts to the database",
        )
    before = ida_segment.get_segm_qty()
    if not svc.load_kext(bundle):
        raise err.Err("kc_load", f"IDA could not load {bundle} from the kernelcache")
    return ida_segment.get_segm_qty() - before


@command("kc_load")
def kc_load(args: dict) -> dict:
    """Load the kexts not loaded yet, one per call (`continue`)."""
    annot.built()
    kexts = args["kexts"]
    have = ida.images()
    todo = [k for k in kexts if k not in have]
    if not todo:
        return {"data": {"images": sorted(have), "loaded": args.get("loaded", [])}}
    bundle = todo[0]
    load(bundle)
    recover.forget()
    loaded = [*args.get("loaded", []), bundle]
    if len(todo) > 1:
        return {"continue": {"loaded": loaded}, "progress": f"loading {todo[1]} ({len(loaded) + 1} of {len(kexts)})"}
    return {"data": {"images": ida.images(), "loaded": loaded}}
