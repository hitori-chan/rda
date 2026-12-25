"""Objects' sizes from XNU's kalloc_type views. A class's own `operator
new` and `operator delete` allocate through a view named for them
(`C::operator delete(void *,unsigned long)::kalloc_type_view_564`), and
the view holds the size:

    struct kalloc_type_view {
        struct zone_view kt_zv;      // 4 pointers; the 3rd names it: "site.C"
        const char *kt_signature;
        uint32_t kt_flags;
        uint32_t kt_size;            // +0x2c: sizeof(C)
        …
    };

The OSMetaClass registration says an IOKit class's size; these cover the
rest (templates, classes not derived from OSObject)."""

import re

import ida_bytes
import ida_name

from .. import ida, names

_VIEW = re.compile(r"^(?P<cls>.+)::operator (?:new|delete)(?:\[\])?::kalloc_type_view_\d+$")


def read() -> dict[str, int]:
    """Class, as rda prints it → its objects' size."""
    if ida.width() != 8:
        return {}
    out: dict[str, int] = {}
    for i in range(ida_name.get_nlist_size()):
        raw = ida_name.get_nlist_name(i)
        if "kalloc_type_view" not in raw:
            continue
        m = _VIEW.match(names.display(raw) or "")
        if m is None:
            continue
        ea = ida_name.get_nlist_ea(i)
        size = ida_bytes.get_dword(ea + 0x2C)
        if 0 < size < 1 << 24 and ida_bytes.get_bytes(ida_bytes.get_qword(ea + 0x10), 5) == b"site.":
            out.setdefault(m["cls"], size)
    return out
