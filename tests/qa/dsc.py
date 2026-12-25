#!/usr/bin/env python
"""Dyld shared cache QA: an image's database built from macOS 27.3's cache
(`rda open dyld_shared_cache_arm64e --image BiometricSupport`), against
what a database with all of libobjc's data gives.

    python tests/qa/dsc.py --db BiometricSupport --cache PATH

Run it in the workspace holding the database; PATH is the cache's
top-level file it was opened from. Exits 1 when a check fails.
"""

import argparse
import json
import subprocess
import sys

IMAGE = "/System/Library/PrivateFrameworks/BiometricSupport.framework/Versions/A/BiometricSupport"

# Every call of the image to a selector stub or to objc_msgSend's family:
# how many, and how many of those a selector was read back for.
SENDS = """
import ida_ua, ida_idp, collections
objc = rda.objc
sels = {ea for n, eas in rda.names.all_names().items() if n.startswith('sel_') for ea in eas}
refs = {r for s in sels for r in objc._refs_to(s) if not objc._is_code(r) and rda.ida.word(r) == s}
wants = sels | refs
reg = objc._register()
calls = collections.Counter(); known = collections.Counter()
insn = ida_ua.insn_t()
for si in segments():
    if not si.get_name().startswith('BiometricSupport:') or not rda.ida.is_code_seg(si):
        continue
    for h in rda.ida.heads(si.start_ea, si.end_ea):
        if not ida_ua.decode_insn(insn, h) or not ida_idp.is_call_insn(insn):
            continue
        for to, _ in objc._targets(h):
            if rda.names.raw(to).startswith('_objc_msgSend$'):
                calls['stub'] += 1; known['stub'] += 1
            elif (form := objc.family(to)) is not None:
                calls[form] += 1; known[form] += objc.selector_at(h, wants, reg)
{'calls': dict(calls), 'known': dict(known)}
"""


def rda(*a, db):
    r = subprocess.run(["rda", "-d", db, "-o", "json", "-q", *a], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"rda {' '.join(a)}: {r.stderr.strip()}")
    return json.loads(r.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--cache", required=True)
    a = ap.parse_args()
    failed = []

    def check(what, ok, got):
        print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else f": {got}"))
        if not ok:
            failed.append(what)

    info = rda("info", db=a.db)
    check(
        "BiometricSupport, and libobjc, which IDA loads with any image",
        info.get("images") == ["BiometricSupport", "libobjc.A.dylib"],
        info.get("images"),
    )
    n = rda("fn", "ls", "-f", "image = BiometricSupport", "--count", db=a.db)
    check("BiometricSupport's 1,654 functions", n == 1654, n)
    rec = info.get("recovered", {})
    got = (rec.get("import_targets"), info.get("segments"))
    check(
        "the imports pass leaves a cache's GOTs to the images it didn't load: 106 segments",
        got == (0, 106),
        got,
    )

    save = rda("find", "calls", "saveCatacombForComponents:", db=a.db)
    got = [(r["loc"], r["send"]) for r in save]
    check(
        "saveCatacombForComponents:'s 3 sends, through its selector stub",
        got
        == [
            ("-[BiometricKitXPCServer saveCatacomb]+0x70", "stub"),
            ("-[BiometricKitXPCServer saveCatacombForIdentity:]+0xd8", "stub"),
            ("-[BiometricKitXPCServer loadCatacombForComponent:]+0x3c8", "stub"),
        ],
        got,
    )
    got = [
        r["loc"]
        for r in rda("find", "calls", "-[BiometricKitXPCServer getCatacombSaveListForComponents:list:]", db=a.db)
    ]
    check(
        "a method by its name: its selector's send in saveCatacombForComponents:",
        got == ["-[BiometricKitXPCServer saveCatacombForComponents:]+0xd8"],
        got,
    )
    init = rda("find", "calls", "init", db=a.db)
    forms = {f: sum(r["send"] == f for r in init) for f in ("stub", "msgSend", "super")}
    check(
        "init's 25 sends: 2 by stub, 3 objc_msgSend (libobjc's), 20 [super init]",
        forms == {"stub": 2, "msgSend": 3, "super": 20},
        forms,
    )
    s = rda("py", SENDS, db=a.db)
    check(
        "every send of the image names its selector: 2,422 stub calls, 30 to objc_msgSendSuper2",
        s["calls"] == {"stub": 2422, "super": 30} and s["known"] == s["calls"],
        s,
    )

    f = "-[BiometricKitXPCServer filterIdentities:withFilter:]"
    c = subprocess.run(["rda", "-d", a.db, "dec", f], capture_output=True, text=True).stdout
    check("dec reads the selectors in the C", 'objc_msgSend(v9, "addObject:"' in c, c[:400])

    r = subprocess.run(["rda", "-d", a.db, "dis", "18a0a0000", "-n", "1"], capture_output=True, text=True)
    check(
        "an address in an image the database did not load names the image",
        r.returncode != 0 and "it is in ANECompiler, an image of the dyld shared cache" in r.stderr,
        r.stderr.strip(),
    )
    o = subprocess.run(["rda", "open", a.cache, "--image", IMAGE, "-o", "json", "-q"], capture_output=True, text=True)
    got = json.loads(o.stdout).get("database") if o.returncode == 0 else o.stderr.strip()
    check("the image by its install path is the same database", got == a.db, got)
    print(f"{len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
