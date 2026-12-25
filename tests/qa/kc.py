#!/usr/bin/env python
"""Kernelcache QA: a kext's database built from a kernelcache (`rda open KC
--kext com.apple.AGXG15C`), against what docs/RESEARCH.md measured.

    python tests/qa/kc.py --db AGXG15C [--kext-db kext]

Run it in the workspace holding the database (and, for the routing hint,
the standalone kext's: `--kext-db`). Exits 1 when a check fails.
"""

import argparse
import json
import re
import subprocess
import sys

KEXT = "com.apple.AGXG15C"
IMAGES = {
    "com.apple.kernel",
    "com.apple.AGXG15C",
    "com.apple.driver.AppleARMPlatform",
    "com.apple.driver.AppleMobileFileIntegrity",
    "com.apple.driver.RTBuddy",
    "com.apple.iokit.CoreAnalyticsFamily",
    "com.apple.iokit.IOGPUFamily",
    "com.apple.iokit.IOReportFamily",
    "com.apple.iokit.IOSurface",
    "com.apple.kec.Libm",
}

# Every BL of the kext: where it goes, and whether a name is there.
BLS = """
import collections, ida_ua, ida_allins
img = rda.ida.image
c = collections.Counter(); named = collections.Counter()
insn = ida_ua.insn_t()
for si in segments():
    if not si.get_name().startswith(args[0] + ':') or not rda.ida.is_code_seg(si):
        continue
    for h in rda.ida.heads(si.start_ea, si.end_ea):
        if ida_ua.decode_insn(insn, h) and insn.itype == ida_allins.ARM_bl:
            t = insn.Op1.addr
            where = img(t) or 'unmapped'
            c[where] += 1
            named[where] += bool(ida_name.get_name(t)) and not ida_name.get_name(t).startswith(('sub_', 'ext_'))
{'targets': dict(c), 'named': dict(named)}
"""

SITES = """
m = rda.cxx.current()
here = [s for s in m.sites if rda.ida.image(s.call) == args[0]]
{'sites': len(here), 'named': sum(1 for s in here if m.name(s) is not None)}
"""


def rda(*a, db):
    r = subprocess.run(["rda", "-d", db, "-o", "json", "-q", *a], capture_output=True, text=True)  # before py's --
    if r.returncode != 0:
        raise RuntimeError(f"rda {' '.join(a)}: {r.stderr.strip()}")
    return json.loads(r.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--kext-db")
    a = ap.parse_args()
    failed = []

    def check(what, ok, got):
        print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else f": {got}"))
        if not ok:
            failed.append(what)

    info = rda("info", db=a.db)
    check("the kernel and AGXG15C's 9 kexts", set(info.get("images", [])) == IMAGES, info.get("images"))

    bl = rda("py", BLS, "--", KEXT, db=a.db)
    out = {k: v for k, v in bl["targets"].items() if k != KEXT}
    named = sum(v for k, v in bl["named"].items() if k != KEXT)
    check("AGXG15C's 6,093 calls into other images", sum(out.values()) == 6093 and "unmapped" not in out, out)
    check("... all land on named functions", named == sum(out.values()), (named, sum(out.values())))

    sites = rda("py", SITES, "--", KEXT, db=a.db)
    check(
        # A tool that follows only a slot's offset written as an immediate
        # finds 2,651 and names 2,531: it misses every call whose slot's
        # offset is added from a register, and 190 whose vtable pointer is
        # read in a pair (docs/RESEARCH.md, QA)
        "4,708 virtual calls in AGXG15C, 4,380 naming a method (standalone: 3,334)",
        sites["sites"] == 4708 and sites["named"] >= 4380,
        sites,
    )

    x = [r for r in rda("xref", "to", "AGXFirmware::bootFirmware", db=a.db) if r.get("method")]
    check("xref to AGXFirmware::bootFirmware: its 2 calls", len(x) == 2, [r["loc"] for r in x])
    # an implementation's, through the vtables IDA 9.5 names and types
    y = [r for r in rda("xref", "to", "AGXArmFirmware::bootFirmware", db=a.db) if r.get("method")]
    check("xref to AGXArmFirmware::bootFirmware: the same 2", [r["loc"] for r in y] == [r["loc"] for r in x], y)
    fw = rda("class", "get", "AGXArmFirmware", db=a.db)
    got = (fw.get("image"), fw.get("bases"), fw.get("size"))
    check("AGXArmFirmware: AGXG15C's, base AGXFirmware, 7768 bytes", got == (KEXT, ["AGXFirmware"], 7768), got)
    sig = rda("fn", "get", "AGXAccelerator::systemDidWake", db=a.db).get("signature", "")
    check(
        "a kext method's `this` is its own class, not IDA's IOService",
        re.search(r"AGXAccelerator \*this", sig),
        sig,
    )

    r = subprocess.run(["rda", "-d", a.db, "dis", "fffffe00078ee038", "-n", "1"], capture_output=True, text=True)
    check(
        "an address in a kext the database did not load names the kext",
        r.returncode != 0 and "it is in com.apple.iokit.IOUSBHostFamily, a kext of the kernelcache" in r.stderr,
        r.stderr.strip(),
    )

    if a.kext_db:
        r = subprocess.run(
            ["rda", "-d", a.kext_db, "dis", "fffffe000857c000", "-n", "1"], capture_output=True, text=True
        )
        check(
            "a kernel address asked of the standalone kext names the database that has it",
            r.returncode != 0 and f"it is in {a.db}, com.apple.kernel" in r.stderr,
            r.stderr.strip(),
        )
    print(f"{len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
