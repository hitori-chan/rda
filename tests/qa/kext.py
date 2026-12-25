#!/usr/bin/env python
"""Kext QA: rda's answers against gd's on the same binary.

    python tests/qa/kext.py --gd-db kext:AGXG15C_1483 --rda-db AGXG15C_1483 [--sample 150]

Run it with the environment both tools need (gd: XDG_STATE_HOME,
GD_PROJECTS_DIR; rda: XDG_DATA_HOME, IDA_NEXUS_STATE_DIR, …), and the
binary opened in both (`gd open`, `rda open`). `--gd-db` is what gd's `-d`
takes (PROJECT:NAME works from any directory). Every difference must be
one of the explained kinds; the script exits 1 if any is not.

Explained differences (docs/RESEARCH.md):
- Ghidra splits a function at PACIBSP: a 4-byte function plus one at +4;
- Ghidra makes `__kalloc_type` statics into 1-byte functions;
- IDA has functions Ghidra leaves without one (`_vfpthunk_`, `__start`, …);
- Ghidra truncates functions that end in a call that never returns, and gd
  finds no virtual call in the code it leaves out;
- Ghidra reads a tail call through a table of records (`ldp x16, x9, [x8,
  #8]; braa x16, x17`) as a switch whose cases are every pointer in the
  records, so `xref to` a setter lists the getters' dispatch.

The C++ checks hold rda to known answers on this kext (the classes, the
calls of methods, how many calls a discriminator names), and to what
rda finds beyond them (bases without a vtable, 0.11), and compare the
virtual calls of sampled methods with gd's `find calls`.
"""

import argparse
import json
import random
import subprocess
import sys


def run(argv):
    r = subprocess.run(argv, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)}: exit {r.returncode}: {r.stderr.strip()}")
    return [json.loads(line) for line in r.stdout.splitlines() if line.strip()]


class Tools:
    def __init__(self, gd_db, rda_db):
        self.gd_db, self.rd = gd_db, rda_db

    def gd(self, *a):
        return run(["gd", "-d", self.gd_db, "-o", "jsonl", "-q", *a])

    def rda(self, *a):
        return run(["rda", "-d", self.rd, "-o", "jsonl", "-q", *a])  # before `py`'s `--`


def addr(s):
    return int(s, 16)


def gd_function(row):
    """The function a gd row is in: gd leaves `function` out when `loc`
    names it (`f+0x1c`); an `addr` row in a function has `function_offset`."""
    if "function" in row:
        return row["function"]
    if "function_offset" in row or "from" in row:
        return row.get("loc", "").rsplit("+0x", 1)[0] or None
    return None


def check_functions(t, report):
    g = {addr(r["address"]): r for r in t.gd("fn", "ls", "--limit", "0")}
    r = {addr(x["address"]): x for x in t.rda("fn", "ls", "--limit", "0")}
    kinds, unexplained = {}, []

    def explain(kind, a):
        kinds.setdefault(kind, []).append(a)

    for a in sorted(set(g) - set(r)):
        row = g[a]
        if (a - 4) in g and g[a - 4]["size"] == 4 and (a - 4) in r:
            explain("ghidra splits a function at PACIBSP", a)
        elif row["size"] == 1 and "code" not in t.rda("addr", f"{a:016x}")[0]:
            explain("ghidra makes a data symbol (kalloc_type, block literal) a 1-byte function", a)
        else:
            unexplained.append(f"gd only: {a:x} {row['name']} size {row['size']}")
    for a in sorted(set(r) - set(g)):
        n = r[a]["name"]
        if n.endswith("_vfpthunk_") or n == "__start" or "_helper_block_" in n:
            explain("ida has a function ghidra leaves without one", a)
        elif r[a]["size"] == 4 and t.rda("dis", f"{a:016x}", "-n", "1")[0]["mnemonic"] == "BRK":
            explain("ida makes a function of a lone BRK", a)
        else:
            unexplained.append(f"rda only: {a:x} {n} size {r[a]['size']}")
    same = set(g) & set(r)
    split = {a - 4 for a in kinds.get("ghidra splits a function at PACIBSP", [])}
    for a in sorted(same):
        if a in split or r[a]["size"] == g[a]["size"]:
            continue
        gcov = coverage(t.gd("dis", g[a]["name"], "--limit", "0"))
        rcov = coverage(t.rda("dis", r[a]["name"], "--limit", "0"))
        extra, missing = rcov - gcov, gcov - rcov
        if missing:
            unexplained.append(f"size: {r[a]['name']}: ida lacks {len(missing)} bytes from {min(missing):x}")
        elif extra:
            where = gd_function(t.gd("addr", f"{min(extra):016x}")[0])
            if where is None:
                explain("ghidra leaves code out of a function (jump table cases, after a noreturn call)", a)
            else:
                unexplained.append(f"size: {r[a]['name']}: ida takes {min(extra):x} from gd's {where}")
    report["functions"] = {
        "gd": len(g),
        "rda": len(r),
        "both": len(same),
        "same_size": sum(1 for a in same if g[a]["size"] == r[a]["size"]),
        "explained": {k: len(v) for k, v in kinds.items()},
        "unexplained": unexplained,
    }
    return g, r, same


def check_xrefs(t, g, r, same, n, report):
    rng = random.Random(1483)
    pool = sorted(same)
    rng.shuffle(pool)
    checked, equal, diffs, explained = 0, 0, [], {}
    for a in pool:
        if checked >= n:
            break
        target = f"{a:016x}"
        gx = t.gd("xref", "to", target, "--limit", "0")
        gset = {
            addr(x["from"])
            for x in gx
            if ("call" in x["kind"] or "jump" in x["kind"]) and gd_function(x) != g[a]["name"]
        }
        rx = t.rda("xref", "to", target, "--limit", "0", "--fields", "from,kind,slot,function")
        rset = {
            addr(x["from"])
            for x in rx
            if x["kind"] in ("call", "jump") and "slot" not in x and x.get("function") != r[a]["name"]
        }  # direct calls: gd's xref to has no virtual ones (check_virtual)
        if not gset and not rset:
            continue
        checked += 1
        if gset == rset:
            equal += 1
            continue
        gkind = {addr(x["from"]): x["kind"] for x in gx}
        why = set()
        for f in rset - gset:
            ins = t.rda("dis", f"{f:016x}", "-n", "1")[0]["mnemonic"]
            row = t.rda("dis", f"{f:016x}", "-n", "1")[0]
            if ins.startswith(("BR", "BLR")):
                why.add("ida resolves an indirect branch (a dispatch table)")
            elif ins == "B" and addr(row["address"]) + 4 == a:
                why.add("a branch to the next instruction (ghidra: flow)")
            elif "code" not in t.gd("addr", f"{f:016x}")[0]:
                why.add("the call is in code ghidra did not disassemble")
            else:
                why.add(None)
        for f in gset - rset:
            if gkind.get(f) == "computed_call":
                why.add("ghidra resolves a computed call (through a pointer slot, a block's invoke)")
            elif gkind.get(f) == "computed_jump" and any(
                x["kind"] == "jump" for x in t.rda("xref", "from", f"{f:016x}", "--limit", "0")
            ):
                # a tail call through a record of a table (copyProperty's
                # {name, getter, adjust, setter}): ghidra's switch analysis
                # takes the records' other pointers as cases too
                why.add("ghidra reads a table of records at a computed jump as its cases, other pointers too")
            else:
                why.add(None)
        if None in why:
            diffs.append(
                f"{r[a]['name']}: gd-only {sorted(hex(x) for x in gset - rset)} rda-only {sorted(hex(x) for x in rset - gset)}"
            )
        for w in why - {None}:
            explained[w] = explained.get(w, 0) + 1
    report["xref_to_calls"] = {
        "functions": checked,
        "equal": equal,
        "explained": explained,
        "differ": diffs[:20],
        "n_differ": len(diffs),
    }


def coverage(rows):
    out = set()
    for x in rows:
        a = addr(x["address"])
        n = len(x["bytes"].rstrip("…")) // 2
        out.update(range(a, a + n))
    return out


def check_dis(t, r, same, n, report):
    rng = random.Random(2701)
    pool = sorted(same)
    rng.shuffle(pool)
    equal, diffs = 0, []
    for a in pool[:n]:
        target = f"{a:016x}"
        gc = coverage(t.gd("dis", target, "-n", "30"))
        rc = coverage(t.rda("dis", target, "-n", "30"))
        end = min(max(gc), max(rc))
        if {x for x in gc if x <= end} == {x for x in rc if x <= end}:
            equal += 1
        else:
            diffs.append(r[a]["name"])
    report["dis_bytes"] = {"functions": n, "equal": equal, "differ": diffs[:20]}


def check_mem(t, n, report):
    segs = [s for s in t.rda("mem", "map") if s.get("class") in ("CONST", "DATA") and s["size"] > 64]
    rng = random.Random(9)
    equal, diffs = 0, []
    for _ in range(n):
        s = rng.choice(segs)
        a = addr(s["start"]) + rng.randrange(0, s["size"] - 32) // 8 * 8
        g = t.gd("mem", "read", f"{a:016x}", "32")[0]["hex"]
        r = t.rda("mem", "read", f"{a:016x}", "32")[0]["hex"]
        if g == r:
            equal += 1
        else:
            diffs.append(f"{a:x}")
    report["mem_read"] = {"reads": n, "equal": equal, "differ": diffs}


def check_dec(t, r, same, n, report):
    rng = random.Random(5)
    pool = sorted(same)
    rng.shuffle(pool)
    targets = [f"{a:016x}" for a in pool[:n]]
    rows = []
    for i in range(0, len(targets), 25):
        rows += run(["rda", "dec", *targets[i : i + 25], "-d", t.rd, "-o", "jsonl", "-q"])
    failed = [x["name"] for x in rows if "error" in x]
    report["dec"] = {"functions": len(rows), "failed": failed}


# Known answers on this kext: the calls of a method, by the call's `loc`
# and the method its discriminator names
VIRTUAL = {
    # who calls AGXFirmware::bootFirmware: 2 of the 9 calls through slot 0x190
    "AGXArmFirmware::bootFirmware": [
        ("AGXAccelerator::systemDidWake+0x144", "AGXFirmware::bootFirmware"),
        ("AGXAccelerator::createHardwareMappingsAndBootFirmware+0x764", "AGXFirmware::bootFirmware"),
    ],
    # the method as AGXFirmware declares it (pure virtual there): the same
    "AGXFirmware::bootFirmware": [
        ("AGXAccelerator::systemDidWake+0x144", "AGXFirmware::bootFirmware"),
        ("AGXAccelerator::createHardwareMappingsAndBootFirmware+0x764", "AGXFirmware::bootFirmware"),
    ],
    # AGXChannel and AGXGart are registered without a vtable
    "AGXChannel::emitTraceEvents": [
        ("AGXFirmware::submitCLChannel+0x1b0", "AGXChannel::emitTraceEvents"),
        ("AGXFirmware::submit3DChannel+0x1b0", "AGXChannel::emitTraceEvents"),
        ("AGXFirmware::submitTAChannel+0x1b0", "AGXChannel::emitTraceEvents"),
    ],
    "AGXGart::registerContextID": [
        ("AGXAccelerator::restartWorkQueue+0x295c", "AGXGart::registerContextID"),
        ("AGXAccelerator::restartWorkQueue+0x29f4", "AGXGart::registerContextID"),
        ("AGXAccelerator::restartWorkQueue+0x2a8c", "AGXGart::registerContextID"),
        ("AGXAccelerator::restartWorkQueue+0x2b24", "AGXGart::registerContextID"),
        ("AGXAccelerator::start+0x15c4", "AGXGart::registerContextID"),
        ("AGXContextIDManager::alloc+0x114", "AGXGart::registerContextID"),
        ("AGXContextIDManager::alloc+0x22c", "AGXGart::registerContextID"),
        ("AGXContextIDManager::alloc+0x2a4", "AGXGart::registerContextID"),
        ("AGXContextIDManager::alloc+0x2fc", "AGXGart::registerContextID"),
        ("AGXContextIDManager::alloc+0x38c", "AGXGart::registerContextID"),
        ("AGXContextIDManager::alloc+0x474", "AGXGart::registerContextID"),
        ("AGXGart::free+0xa8", "AGXGart::registerContextID"),
        ("AGXGart::free+0x180", "AGXGart::registerContextID"),
        ("AGXGart::free+0x258", "AGXGart::registerContextID"),
        ("AGXGart::free+0x330", "AGXGart::registerContextID"),
    ],
    # the other calls through slot 0x190
    "AGXCommandDescriptor::incrementSubmittedKicks": [
        ("AGX3DChannelSKU::submitBuffer+0x3f4", "AGXCommandDescriptor::incrementSubmittedKicks"),
        ("AGX3DChannelSKU::submitBuffer+0x6f0", "AGXCommandDescriptor::incrementSubmittedKicks"),
        ("AGXChannel::submitSharedEventSignal+0x320", "AGXCommandDescriptor::incrementSubmittedKicks"),
        ("AGXChannel::submitRemoteNodeCommand+0x434", "AGXCommandDescriptor::incrementSubmittedKicks"),
        ("AGXCLChannelSKU::submitBuffer+0x344", "AGXCommandDescriptor::incrementSubmittedKicks"),
        ("AGXTAChannelSKU::submitBuffer+0x5c0", "AGXCommandDescriptor::incrementSubmittedKicks"),
    ],
    # AGXCommandQueuePMConfig's vtable fits under AGXFirmware's, with an
    # init(AGXAccelerator *) in the same slot: the better attested base wins
    "AGXArmFirmware::init": [("AGXAccelerator::start+0x23c4", "AGXFirmware::init")],
    "AGXCommandQueuePMConfig::init": [("AGXCommandQueue::init+0x2ec", "AGXCommandQueuePMConfig::init")],
    "AGXArmFirmware::allocFirmwareData": [("AGXFirmware::init+0x80", "AGXFirmware::allocFirmwareData")],
    # declared in another image: OSObject (libkern)
    "AGXArmFirmware::free": [("AGXAccelerator::stop+0x1150", "OSObject::free")],
    # declared in a base the compiler left no vtable for, known by the methods
    # G15::AGXArmFenderChinook's vtable holds of it: 1 of the 183 calls through slot 0x20
    "G15::AGXFenderCommon::enableGPCHostInterrupts": [
        ("AGXFirmware::enableSleepInterrupt+0x38", "AGXFender::enableGPCHostInterrupts")
    ],
}


def check_cxx(t, report):
    """Classes and virtual calls: the known answers on this kext."""
    bad = []

    def check(what, ok, got):
        if not ok:
            bad.append(f"{what}: {got}")

    rows = t.rda("class", "ls", "--limit", "0")
    classes = {c["class"]: c for c in rows}
    got = (len(rows), len(classes), sum("vtable" in r for r in rows), sum("metaclass" in r for r in rows))
    # 9 bases without a vtable here (AGXFender, PerfCtrCommand, IOGPUFamily's IOGPUMemory…), known by their methods
    check("135 classes, 133 names (a clone's suffix), 103 vtables, 99 metaclasses", got == (135, 133, 103, 99), got)
    fw = classes.get("AGXArmFirmware", {})
    got = (fw.get("bases"), fw.get("size"), fw.get("slots"))
    check("AGXArmFirmware", got == (["AGXFirmware"], 7768, 314), got)
    cl = {k: v for k, v in classes.get("AGXCLChannel", {}).items() if k != "metaclass"}
    check("AGXCLChannel", cl == {"class": "AGXCLChannel", "bases": ["AGXChannel"], "size": 504}, cl)
    st = classes.get("AGXFirmwareResourceStack<unsigned long long,AGXLateEvalEvent>", {})
    check("a template class's size, from its kalloc_type view", st.get("size") == 200, st)
    for target, want in VIRTUAL.items():
        rows = t.rda("xref", "to", target, "--limit", "0")
        got = [(x["loc"], x.get("method")) for x in rows if "slot" in x and x["kind"] in ("call", "jump")]
        check(f"xref to {target}", got == want, got)
    rec = t.rda("info")[0]["recovered"]
    got = (rec["virtual_calls"], rec["virtual_named"], rec["virtual_qualified"])
    # 15 named through a base without a vtable: 10 AGXFender's, 5 PerfCtrCommand's; 190 with the
    # vtable pointer read in a pair (`ldp x16, x8, [x0]`), 1 named
    check("4708 virtual calls, 3350 naming a method, 127 qualified", got == (4708, 3350, 127), got)
    report["cxx"] = {"checks": 5 + len(VIRTUAL), "failed": bad}


SITES = """
import idc
def idiom(call):
    # the slot's offset added from a register: mov x17, #off ... add xN, xN, x17
    ea, seen_add = call, False
    for _ in range(12):
        ea = idc.prev_head(ea, 0)
        if ea == BADADDR:
            break
        mn, o0, o1, o2 = idc.print_insn_mnem(ea), idc.print_operand(ea, 0), idc.print_operand(ea, 1), idc.print_operand(ea, 2)
        if mn == "ADD" and o0 == o1 and o2 == "X17":
            seen_add = True
        elif seen_add and mn == "MOV" and o0 == "X17" and o1.startswith("#"):
            return True
    return False
m = rda.cxx.current()
out = {}
for a in args:
    ea = int(a, 16)
    s = m.site(ea)
    d = m.name(s) if s is not None else None
    out[a] = {"site": s is not None, "disc": s.disc if s is not None else None, "method": d.method if d else None, "idiom": idiom(ea), "jump": bool(s and s.jump)}
out
"""


def sites(t, addrs):
    """What rda reads at these calls, and whether the slot's offset is added
    from a register there."""
    if not addrs:
        return {}
    r = t.rda("py", SITES, "--", *[f"{a:x}" for a in addrs])
    return {int(k, 16): v for k, v in r[0].items()}


def spelled(name):
    """A method's name as both tools spell it: Ghidra writes a template's
    `unsigned long long` as `unsigned_long_long`."""
    return name.replace(" ", "_") if name else name


def check_virtual(t, n, report):
    """Virtual calls of methods in vtables: rda's `xref to` against gd's
    `find calls`."""
    rng = random.Random(2701)
    slots = []
    for c in t.rda("class", "ls", "--limit", "0", "-f", "slots > 0"):
        slots += [s["target"] for s in t.rda("class", "slots", c["class"], "--limit", "0") if "::" in s["target"]]
    pool = sorted(set(slots))
    rng.shuffle(pool)
    checked, equal, diffs, explained = 0, 0, [], {}
    for m in pool[:n]:
        try:
            gx = t.gd("find", "calls", m, "--limit", "0")
        except RuntimeError:
            continue
        gset = {(addr(x["from"]), spelled(x.get("method"))) for x in gx if "slot" in x}
        rx = t.rda("xref", "to", m, "--limit", "0")
        rset = {
            (addr(x["from"]), spelled(x.get("method"))) for x in rx if "slot" in x and x["kind"] in ("call", "jump")
        }
        checked += 1
        if gset == rset:
            equal += 1
            continue
        unexplained = set()
        info = sites(t, [f for f, _ in (gset ^ rset)])
        gd_at = {f for f, _ in gset}
        named_here = {mm for _, mm in rset if mm}
        for f, meth in gset - rset:
            i = info.get(f, {})
            if meth is None and i.get("disc") is not None and spelled(i.get("method")) not in named_here:
                w = (
                    "gd lists a call through the slot unnamed; the discriminator rda reads there names another method"
                    + (" (the slot's offset added from a register)" if i.get("idiom") else "")
                )
                explained[w] = explained.get(w, 0) + 1
            else:
                unexplained.add((f, meth))
        for f, meth in rset - gset:
            i = info.get(f, {})
            if f in gd_at and meth is not None and i.get("disc") is not None:
                w = "gd lists the call unnamed; the discriminator rda reads there names the method"
            elif f not in gd_at and i.get("idiom"):
                w = "gd misses a call whose slot's offset is added from a register"
            elif f not in gd_at and i.get("jump"):
                w = "gd misses a virtual tail call (a jump through the slot)"
            elif gd_function(t.gd("addr", f"{f:016x}")[0]) is None:
                w = "the call is in code ghidra left out of a function (gd scans functions only)"
            else:
                unexplained.add((f, meth))
                continue
            explained[w] = explained.get(w, 0) + 1
        if unexplained:
            diffs.append(f"{m}: unexplained {sorted((hex(f), mm) for f, mm in unexplained)[:6]}")
    report["virtual_calls"] = {
        "methods": checked,
        "equal": equal,
        "explained": explained,
        "differ": diffs[:20],
        "n_differ": len(diffs),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gd-db", required=True, help="the program, as gd's -d takes it (PROJECT:NAME)")
    ap.add_argument("--rda-db", required=True)
    ap.add_argument("--sample", type=int, default=150)
    ap.add_argument("--checks", default="functions,xrefs,dis,mem,dec,cxx,virtual", help="which, comma-separated")
    a = ap.parse_args()
    t = Tools(a.gd_db, a.rda_db)
    want = set(a.checks.split(","))
    report = {}
    if want & {"functions", "xrefs", "dis", "dec"}:
        g, r, same = check_functions(t, report)
        if "xrefs" in want:
            check_xrefs(t, g, r, same, a.sample, report)
        if "dis" in want:
            check_dis(t, r, same, a.sample // 2, report)
        if "dec" in want:
            check_dec(t, r, same, a.sample, report)
    if "mem" in want:
        check_mem(t, a.sample // 3, report)
    if "cxx" in want:
        check_cxx(t, report)
    if "virtual" in want:
        check_virtual(t, a.sample // 3, report)
    print(json.dumps(report, indent=1))
    failed = {
        "functions": lambda d: d["unexplained"],
        "xref_to_calls": lambda d: d["n_differ"],
        "dis_bytes": lambda d: d["differ"],
        "mem_read": lambda d: d["differ"],
        "dec": lambda d: d["failed"],
        "cxx": lambda d: d["failed"],
        "virtual_calls": lambda d: d["n_differ"],
    }
    sys.exit(1 if any(failed[k](v) for k, v in report.items()) else 0)


if __name__ == "__main__":
    main()
