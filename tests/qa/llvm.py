#!/usr/bin/env python
"""rda's answers against LLVM's reading of the same AArch64 code.

    python tests/qa/llvm.py --db AGXG15C_1483 [--image com.apple.AGXG15C] [--sample 100] [--seed 1]

It takes the code's bytes from the database (one image's, with `--image`),
has `llvm-objdump` read them, and asks rda about a sample of what is
there. The script finds what it asks for on its own: from LLVM's
instructions, never from IDA's.

- calls: who calls a function by a `bl`: `xref to F -f 'kind = call'`
  has every site and no other;
- constants: where an instruction holds a number: `find const N`;
- memory: the loads and stores at an offset from a pointer the code got
  (an argument, a value loaded), followed in a straight line:
  `xref to '*($p + N)' --all`. Where rda has another offset, the
  pointer came from further away than a straight line shows, and at most
  1 in 20 may; one it has nowhere is an error;
- C: the direct calls of a function are in its C (`dec`), by name, or
  in the note of what the C leaves out. Hex-Rays never prints a C++
  exception's handler, so 2% may be missing.

A line for each check; the exit code is 1 if one fails. rda needs its
environment (XDG_DATA_HOME, IDA_NEXUS_STATE_DIR, …) and the database open.
"""

import argparse
import bisect
import collections
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

RDA = os.environ.get("RDA", "rda")
LINE = re.compile(r"\s*([0-9a-f]+):\s+(\S+)\s*(.*?)(?:\s*//.*)?$")
MEMORY = re.compile(r"(ld|st)(r|ur|p|np)(b|h|sw|sb|sh)?$")
AT = re.compile(r"\[(\w+)(?:, #(-?0x[0-9a-f]+|-?\d+))?\](!)?(?:, #(-?0x[0-9a-f]+|-?\d+))?$")
CODE = """
import ida_bytes, json, sys
image = {image!r}
out, blob = [], open({path!r}, "wb")
for si in rda.ida.segments():
    code = rda.ida.is_code_seg(si) and not rda.ida.is_extern(si)
    if code and (not image or rda.ida.image(si.start_ea) == image):
        data = ida_bytes.get_bytes(si.start_ea, si.end_ea - si.start_ea)
        if data:
            out.append((si.start_ea, len(data)))
            blob.write(data)
blob.close()
json.dumps(out)
"""
RECORDED = """
import json
json.dumps([a for a in {at!r} if not any(x[0] == a for x in rda.addrs._accesses(rda.ida.func_start(a)))])
"""


class Tool:
    def __init__(self, db: str):
        self.db = db

    def text(self, *args: str) -> str:
        p = subprocess.run([RDA, "-d", self.db, *args], capture_output=True, text=True)
        if p.returncode:
            sys.exit(f"rda {' '.join(args)[:200]}: {p.stderr.strip()[:400]}")
        return p.stdout + (p.stderr if args[0] == "dec" else "")  # what its C leaves out, it says

    def rows(self, *args: str) -> list[dict]:
        return [json.loads(line) for line in self.text(*args, "--limit", "0", "-o", "jsonl").splitlines()]

    def py(self, code: str):
        with tempfile.NamedTemporaryFile("w", suffix=".py") as f:
            f.write(code)
            f.flush()
            out = json.loads(self.text("py", "-F", f.name, "-o", "json"))
        out = out.get("result", out) if isinstance(out, dict) else out
        return json.loads(out) if isinstance(out, str) else out


def instructions(tool: Tool, image: str | None) -> list[tuple[int, str, str]]:
    """(address, mnemonic, operands) of the code, as LLVM reads it."""
    out = []
    with tempfile.TemporaryDirectory() as d:
        blob = Path(d, "code")
        ranges = tool.py(CODE.format(image=image, path=str(blob)))
        data, at = blob.read_bytes(), 0
        for i, (start, size) in enumerate(ranges):
            raw, obj = Path(d, f"{i}.bin"), Path(d, f"{i}.o")
            raw.write_bytes(data[at : at + size])
            at += size
            flags = ["--rename-section", ".data=.text,code,alloc,load,readonly"]
            subprocess.run(["llvm-objcopy", "-I", "binary", "-O", "elf64-littleaarch64", *flags, raw, obj], check=True)
            dump = ["llvm-objdump", "-d", "--no-show-raw-insn", "--mattr=+all", f"--adjust-vma={start:#x}", obj]
            for line in subprocess.run(dump, check=True, capture_output=True, text=True).stdout.splitlines():
                if m := LINE.match(line):
                    out.append((int(m[1], 16), m[2], re.sub(r"\s*<[^>]*>$", "", m[3])))
    return sorted(out)


def demangled(names: list[str]) -> list[str]:
    """A thunk's name is IDA's `j_` and the symbol it left as it is."""
    thunks = [n for n in names if re.match(r"j_+Z", n)]
    plain = "\n".join(re.sub(r"^j_+", "__", n) for n in thunks)
    out = subprocess.run(["llvm-cxxfilt", "-_"], input=plain, check=True, capture_output=True, text=True)
    whole = dict(zip(thunks, out.stdout.splitlines(), strict=True))
    return [whole.get(n, n) for n in names]


def wide(reg: str) -> str:
    return "x" + reg[1:] if reg[0] in "wx" and reg[1:].isdigit() else reg


def accesses(code: list[tuple[int, str, str]], functions: list[tuple[int, int]]) -> dict[int, set[int]]:
    """Offset → the loads and stores there from a pointer, each function
    read from its start to its end as if it had no branches. A register's
    value: (kind, offset): `ptr`, `sp`, `glob` (an address), None: unknown.
    One the function points at its own stack anywhere is left out: a branch
    may bring that value."""
    index = {a: i for i, (a, _, _) in enumerate(code)}
    out = collections.defaultdict(set)
    for start, size in functions:
        regs: dict[str, tuple[str, int | None]] = {"sp": ("sp", 0), "x29": ("sp", 0)}
        first = index.get(start, len(code))
        body = code[first : bisect.bisect_left(code, (start + size,), first)]
        local = {
            m[1] for _, op, t in body if op in ("add", "sub", "mov") and (m := re.match(r"(x\d+), (?:sp|x29)\b", t))
        }
        for a, m, operands in body:
            ops = operands.split(", ")
            d = wide(ops[0]) if ops[0] else ""
            if MEMORY.match(m) and (t := AT.search(operands)):
                base = wide(t[1])
                kind, off = regs.get(base, ("ptr", 0))
                by, after = int(t[2] or "0", 0), int(t[4] or "0", 0)
                if kind == "ptr" and off is not None and off + by >= 0x40 and base not in local:
                    out[off + by].add(a)
                moved = by if t[3] else after
                if moved and base != "sp":
                    regs[base] = (kind, None if off is None else off + moved)
                if m.startswith("ld"):
                    for r in ops[: 2 if m.startswith(("ldp", "ldnp")) else 1]:
                        regs[wide(r)] = ("ptr", 0)
            elif m in ("adrp", "adr"):
                regs[d] = ("glob", 0)
            elif m == "mov" and len(ops) == 2 and ops[1][0] in "xs" and not ops[1].startswith("#"):
                regs[d] = regs.get(wide(ops[1]), ("ptr", 0))
            elif m in ("add", "sub") and len(ops) > 2 and ops[2].startswith("#"):
                kind, off = regs.get(wide(ops[1]), ("ptr", 0))
                n = int(ops[2][1:], 0) << (12 if ops[-1] == "lsl #12" else 0)
                regs[d] = (kind, None if off is None else off + (n if m == "add" else -n))
            elif m.startswith("bl"):
                for r in range(18):
                    regs.pop(f"x{r}", None)
            elif d and not m.startswith(("st", "cmp", "cmn", "tst", "ccmp", "cb", "tb", "b")):
                known = {regs.get(wide(o), ("", 0))[0] for o in ops[1:]}
                regs[d] = ("glob" if "glob" in known else "sp" if "sp" in known else "ptr", None)
    return out


def check(name: str, asked: str, wrong: list, limit: int = 0) -> bool:
    ok = len(wrong) <= limit
    shown = "" if not wrong else f": {len(wrong)}: " + "; ".join(map(str, wrong[:6])) + (" …" if len(wrong) > 6 else "")
    print(f"{'ok  ' if ok else 'FAIL'} {name}: {asked}{shown}", flush=True)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--image")
    ap.add_argument("--sample", type=int, default=100)
    ap.add_argument("--seed", type=int, default=1)
    o = ap.parse_args()
    pick = random.Random(o.seed)
    tool = Tool(o.db)
    only = ["-f", f"image = {o.image}"] if o.image else []

    rows = tool.rows("fn", "ls", "--fields", "address,size,name", *only)
    functions = sorted((int(r["address"], 16), r["size"]) for r in rows)
    names = dict(zip((int(r["address"], 16) for r in rows), demangled([r["name"] for r in rows]), strict=True))
    starts = [f for f, _ in functions]

    def holds(a: int) -> int | None:
        i = bisect.bisect_right(starts, a) - 1
        return starts[i] if i >= 0 and a < starts[i] + functions[i][1] else None

    code = [i for i in instructions(tool, o.image) if holds(i[0]) is not None]  # a cache's code segments hold data too
    print(f"{len(code)} instructions, {len(functions)} functions")
    good = True

    def ask(items: list, one) -> list:
        one(items[0])  # what rda reads once is read before the rest ask
        with ThreadPoolExecutor(4) as pool:
            return [w for ws in pool.map(one, items) for w in ws]

    def some(items) -> list:
        items = sorted(items)
        return pick.sample(items, min(o.sample, len(items)))

    calls = collections.defaultdict(set)
    for a, m, ops in code:
        if m == "bl" and re.fullmatch(r"0x[0-9a-f]+", ops):
            calls[int(ops, 16)].add(a)

    def call(t: int) -> list:
        got = {
            int(r["from"], 16) for r in tool.rows("xref", "to", hex(t), "-f", "kind = call", *only) if not r.get("slot")
        }
        return [f"{hex(a)} {'missing' if a in calls[t] else 'extra'} for {hex(t)}" for a in sorted(got ^ calls[t])]

    targets = some(t for t in calls if t in names)
    good &= check("calls", f"{sum(len(calls[t]) for t in targets)} of {len(targets)} functions", ask(targets, call))

    numbers = collections.defaultdict(set)
    for i, (a, m, ops) in enumerate(code):
        if m in ("mov", "cmp", "and", "orr", "tst", "subs", "cmn") and (t := re.search(r"#(0x[0-9a-f]+|\d+)$", ops)):
            if m == "mov" and any(n == "movk" for _, n, _ in code[i + 1 : i + 4]):
                continue  # the low half of a value two instructions make
            if 0x40 <= int(t[1], 0) < 1 << 32:
                numbers[int(t[1], 0)].add(a)

    def number(c: int) -> list:
        got = {int(r["address"], 16) for r in tool.rows("find", "const", hex(c), *only)}
        return [f"{hex(a)} missing for {hex(c)}" for a in sorted(numbers[c] - got)]

    values = some(c for c in numbers if len(numbers[c]) < 300)
    good &= check("constants", f"{sum(len(numbers[c]) for c in values)} of {len(values)} values", ask(values, number))

    memory = accesses(code, functions)

    unknown = []

    def offset(k: int) -> list:
        got = {int(r["from"], 16): r["base"] for r in tool.rows("xref", "to", f"*($p + {k:#x})", "--all", *only)}
        unknown.extend(a for a in memory[k] if got.get(a) == "unknown")
        return [a for a in sorted(memory[k]) if a not in got]

    offsets = some(k for k in memory if len(memory[k]) < 400)
    elsewhere = ask(offsets, offset)
    lost = tool.py(RECORDED.format(at=elsewhere)) if elsewhere else []
    sites = sum(len(memory[k]) for k in offsets)
    further = [a for a in elsewhere if a not in lost]
    asked = f"{sites} at {len(offsets)} offsets, {len(further)} from a pointer further away, {len(unknown)} unknown"
    good &= check("memory", asked, [hex(a) for a in lost], limit=sites // 100)
    vague = [hex(a) for a in further + unknown]
    good &= len(vague) <= sites // 20 or check("memory", "more than 1 in 20 further away or unknown", vague)

    made = collections.defaultdict(set)
    for t, sites_ in calls.items():
        for a in sites_ if t in names else ():
            if (f := holds(a)) is not None:
                made[f].add(t)

    def printed(f: int) -> list:
        text = tool.text("dec", hex(f))
        out = []
        for t in sorted(made[f]):
            if re.match(r"(j_)?_*(objc_|stack_chk_fail|OUTLINED_FUNCTION)", names[t]):
                continue  # Hex-Rays prints a message, nothing, the function's instructions
            last = re.sub(r"\(.*| \[.*", "", names[t]).split("::")[-1].lstrip("_")
            if last not in text:
                out.append(f"{names[t]} in {names[f]}")
        return out

    several = some(f for f, size in functions if 2 <= len(made[f]) and size < 0x2000)
    callees = sum(len(made[f]) for f in several)
    good &= check("C", f"{callees} callees of {len(several)} functions", ask(several, printed), limit=callees // 50)
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
