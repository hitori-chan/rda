"""Dyld shared caches: images loaded into a database of the cache's header
(`rda open DSC --image NAME`). IDA 9.5's loader maps the header alone and
its dscu plugin loads images on demand (`ida_dscu`), each with the stubs,
GOTs and libobjc parts it uses; an image's segments are named
`image:segment.section` (`BiometricSupport:__TEXT.__text`), so an
address's image is the name's part before the colon, as in a
kernelcache's database.

libobjc comes with every image, and with it the Objective-C tables and
each selector's string, of every image there is: `__OBJC_RO`, 124 MB, of
which one image uses some 5. The store has a stand-in for the file that
holds them (`dsc::stand_in`), so IDA makes the segment without its bytes,
and here the pages the loaded images refer to are read from the file
itself, before IDA's Objective-C plugin looks for them."""

import array
import glob
import mmap
import os
import struct

import ida_bytes
import ida_dscu
import ida_idp
import ida_loader
import ida_segment

from . import annot, err, ida, rawtext, recover
from .registry import command


def _svc():
    svc = ida_dscu.get_dscu_svc()
    return svc if svc is not None and svc.get_images_count() else None


def images() -> list[str]:
    """The images the database loaded from its dyld shared cache, by their
    install path's last part; none in another database."""
    svc = _svc()
    if svc is None:
        return []
    n = svc.get_images_count()
    return sorted((svc.get_image_name(i) or "").rsplit("/", 1)[-1] for i in range(n) if svc.is_image_loaded(i))


def unloaded(ea: int) -> str | None:
    """The image of the database's dyld shared cache that holds `ea` when
    the database didn't load it (its install path's last part), else
    None."""
    svc = _svc()
    if svc is None:
        return None
    info = svc.locate_address(ea)
    if not info.valid():
        return None
    i = info.region.image_index
    if i < 0 or i >= svc.get_images_count() or svc.is_image_loaded(i):
        return None
    name = svc.get_image_name(i) or ""
    return name.rsplit("/", 1)[-1] or None


PAGE = 0x1000


class _Shared:
    """The file a stand-in stands for (`whole`; `top`: the cache's top-level
    file): the addresses its data is mapped at, and the one that method
    lists' strings count from."""

    def __init__(self, top: str, whole: str):
        with open(top, "rb") as f:
            head = f.read(0x10000)
        with open(whole, "rb") as f:
            self.data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        base = _mappings(head)[0][0]
        table = base + struct.unpack_from("<Q", head, 0x1D0)[0]
        self.address, size, self.offset = next(m for m in _mappings(self.data) if m[0] <= table < m[0] + m[1])
        self.end = self.address + size
        at = self.offset + table - self.address
        self.strings = base + struct.unpack_from("<q", self.data, at + 48)[0]

    def read(self, ea: int, n: int) -> bytes:
        at = self.offset + ea - self.address
        return self.data[at : at + n]


def _mappings(head) -> list[tuple[int, int, int]]:
    """(address, size, offset in the file) of a cache file's mappings."""
    off, n = struct.unpack_from("<II", head, 0x10)
    return [struct.unpack_from("<QQQ", head, off + 32 * i) for i in range(n)]


def _uuid(path: str) -> bytes | None:
    try:
        with open(path, "rb") as f:
            return f.read(0x68)[0x58:]
    except OSError:
        return None


def _shared() -> _Shared | None:
    """The file whose stand-in the store has, if it has one: the build's the
    database is of, as the link leads where the cache was."""
    svc = _svc()
    top = svc.get_input_file_path() if svc is not None else None
    for whole in glob.glob(glob.escape(top) + ".*.whole") if top else []:
        uuid = _uuid(whole)
        if uuid is None or uuid != _uuid(whole.removesuffix(".whole")):
            file = os.path.realpath(whole)
            raise err.Err(
                "dsc_gone",
                f"{file} {'is gone' if uuid is None else 'is of another build now'}, and this data is read from it",
                "put the dyld shared cache this database was made from back there",
            )
        return _Shared(top, whole)
    return None


def load(image: str) -> int:
    """Add `image` (an install path) of the database's cache; its
    segments."""
    svc = _svc()
    if svc is None:
        raise err.Err("dsc_load", "IDA's dscu plugin did not load this dyld shared cache: it cannot add images to it")
    i = svc.get_image_index(image)
    if i < 0:
        raise err.Err("dsc_load", f"the dyld shared cache has no image {image}")
    before = ida_segment.get_segm_qty()
    if not svc.is_image_loaded(i):
        fill = _Fill()
        fill.hook()
        try:
            loaded = svc.load_image(i)
        finally:
            fill.unhook()
        if not loaded:
            raise err.Err("dsc_load", f"IDA could not load {image} from the dyld shared cache")
        if fill.failed is not None:
            raise fill.failed
    return ida_segment.get_segm_qty() - before


class _Fill(ida_idp.IDB_Hooks):
    """Once an image's segments are there, and before the Objective-C
    plugin reads them: the bytes the stand-in left out."""

    def __init__(self):
        super().__init__()
        self.failed: Exception | None = err.Err("dsc_load", "IDA loaded the image and never said so")

    def loader_finished(self, *_):
        try:
            if (shared := _shared()) is not None:
                fill(shared)
            self.failed = None
        except Exception as e:  # raised once IDA is done: an exception here is only printed
            self.failed = e


def fill(shared: _Shared) -> int:
    """Read from `shared` what the loaded images refer to of libobjc's
    `__OBJC_RO`, and an image's own segments in the file whole: the bytes
    added."""
    wanted: set[int] = set()
    others = []
    for si in list(ida.segments()):
        if shared.address <= si.start_ea < shared.end:
            if si.get_name().endswith(":__OBJC_RO"):
                others.append((si.start_ea, si.end_ea, False))
            else:
                others.append((si.start_ea, si.end_ea, True))
        elif not si.get_name().startswith("DYLD_CACHE_HEADER"):
            data = ida_bytes.get_bytes(si.start_ea, si.end_ea - si.start_ea) or b""
            wanted |= refers(
                si.start_ea, data, shared, ida.is_code_seg(si), ida.section(si).endswith("__objc_methlist")
            )
    return sum(
        _put(shared, lo, hi, range(lo // PAGE, (hi - 1) // PAGE + 1) if whole else sorted(wanted))
        for lo, hi, whole in others
    )


def _put(shared: _Shared, lo: int, hi: int, pages) -> int:
    """The bytes of `pages` (in order) the segment [lo, hi) doesn't have
    yet, read from `shared`, those side by side at once: how many."""
    runs: list[list[int]] = []
    for p in pages:
        start, end = max(p * PAGE, lo), min((p + 1) * PAGE, hi)
        if start >= end or ida_bytes.is_loaded(start):
            continue
        if runs and runs[-1][1] == start:
            runs[-1][1] = end
        else:
            runs.append([start, end])
    for start, end in runs:
        ida_loader.mem2base(shared.read(start, end - start), start, -1)
    return sum(end - start for start, end in runs)


def fill_at(ea: int, size: int) -> None:
    """Read the bytes at `ea` a stand-in left out, when a command asks for
    them. No write: the database isn't changed by it, nor what was made from
    it but the text searched there."""
    si = ida.seg(ea)
    if si is None or not si.get_name().endswith(":__OBJC_RO"):
        return
    last = min(ea + size, si.end_ea) - 1
    pages = [p for p in range(ea // PAGE, last // PAGE + 1) if not ida_bytes.is_loaded(max(p * PAGE, ea))]
    if pages and (shared := _shared()) is not None and shared.address <= si.start_ea < shared.end:
        _put(shared, si.start_ea, si.end_ea, pages)
        rawtext.forget(si.start_ea)


def refers(ea: int, data: bytes, shared, code: bool = False, methods: bool = False) -> set[int]:
    """The pages of `shared` that `data`, at `ea`, refers to: by a pointer,
    in `code` by an `ADRP`, in relative method lists (`methods`) as a
    selector or its types; and the next page where a string goes on into it."""
    lo, hi = shared.address, shared.end
    first, last = lo // PAGE, (hi - 1) // PAGE
    lead = -ea % 8
    pages = {x // PAGE for x in array.array("Q", data[lead : lead + (len(data) - lead) // 8 * 8]) if lo <= x < hi}
    if code:
        words = array.array("I", data[: len(data) // 4 * 4])
        for i in [i for i, x in enumerate(words) if x & 0x9F000000 == 0x90000000]:
            imm = (words[i] >> 5 & 0x7FFFF) << 2 | words[i] >> 29 & 3
            page = (ea + 4 * i) // PAGE + imm - ((imm & 1 << 20) << 1)
            if first <= page <= last:
                pages.add(page)
    if methods:
        pages |= {t // PAGE for t in _strings(ea, data, shared.strings) if lo <= t < hi}
    on = {p + 1 for p in pages if p < last and shared.read(p * PAGE + PAGE - 1, 1) != b"\0"}
    return pages | on


def _strings(ea: int, data: bytes, base: int):
    """The addresses of the selectors and types in relative method lists:
    each list its entries' size and flags, how many, then three offsets an
    entry (name, types, code), from the field itself, or, a flag says for
    the name's and another for the types', from `base`."""
    at = 0
    while at + 8 <= len(data):
        flags, n = struct.unpack_from("<II", data, at)
        if flags & 0xFFFC != 12 or at + 8 + 12 * n > len(data):
            at += 8
            continue
        for i in range(at + 8, at + 8 + 12 * n, 12):
            name, types = struct.unpack_from("<ii", data, i)
            yield name + (base if flags & 0x40000000 else ea + i)
            yield types + (base if flags & 0x20000000 else ea + i + 4)
        at = (at + 8 + 12 * n + 7) & ~7


@command("dsc_load")
def dsc_load(args: dict) -> dict:
    """Load the images not loaded yet, one per call (`continue`)."""
    annot.built()
    want = args["images"]
    svc = _svc()
    todo = [i for i in want if svc is None or not svc.is_image_loaded(svc.get_image_index(i))]
    if not todo:
        return {"data": {"images": images(), "loaded": args.get("loaded", [])}}
    load(todo[0])
    recover.forget()
    loaded = [*args.get("loaded", []), todo[0]]
    if len(todo) > 1:
        return {"continue": {"loaded": loaded}, "progress": f"loading {todo[1]} ({len(loaded) + 1} of {len(want)})"}
    return {"data": {"images": images(), "loaded": loaded}}
