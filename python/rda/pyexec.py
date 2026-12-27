"""`rda py`: Python in the database, with rda's helpers in scope. The value
of the last line is the answer: a list of dicts prints as rows (so
`--fields`, `-f` and `-o` work), a dict as one object, anything else as
text. What the code prints goes to rda's stdout, also when it raises: the
error names its line."""

import ast
import difflib
import importlib
import inspect
import re
import shlex

from . import err, fmt, hooks, ida, keeper, names, target, unsaved
from .registry import command

_MODULES = (
    "idc",
    "idautils",
    "idaapi",
    "ida_bytes",
    "ida_funcs",
    "ida_name",
    "ida_segment",
    "ida_ua",
    "ida_xref",
    "ida_typeinf",
    "ida_nalt",
    "ida_lines",
    "ida_ida",
    "ida_auto",
    "ida_idaapi",
    "ida_frame",
    "ida_offset",
    "ida_hexrays",
    "ida_kernwin",
    "ida_loader",
    "ida_entry",
    "ida_search",
    "ida_problems",
)


def namespace() -> dict:
    ns = {"__name__": "__rda_py__", "__builtins__": __builtins__}
    for m in _MODULES:
        try:
            ns[m] = importlib.import_module(m)
        except ImportError:
            pass
    import sys

    ns.update(
        rda=sys.modules[__package__],  # rda's own modules: rda.cxx.current(), rda.ida.image(ea), …
        resolve=target.resolve,  # "name+0x10" → address (an address as it is)
        func=target.function,  # target or address → entry of the function holding it
        addr=fmt.addr,  # address → "fffffe0007c4e0b0"
        hx=fmt.hx,
        loc=names.loc,  # address → "name+0xoff"
        qualified=names.qualified,  # address → printed name
        row=fmt.row,  # dict without empty fields
        functions=ida.functions,  # entries, in order
        segments=ida.segments,
        BADADDR=ida.BADADDR,  # as IDA's own console has it
    )
    return ns


def _jsonable(v, depth=0):
    if depth > 20:
        return repr(v)
    if v is None or isinstance(v, (bool, str, float)):
        return v
    if isinstance(v, int):
        return v
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    if isinstance(v, dict):
        return {str(k): _jsonable(x, depth + 1) for k, x in v.items()}
    if isinstance(v, (list, tuple, set, frozenset)):
        return [_jsonable(x, depth + 1) for x in v]
    if hasattr(v, "__iter__") and not isinstance(v, (str, bytes)):
        try:
            return [_jsonable(x, depth + 1) for x in v]
        except Exception:  # noqa: BLE001
            pass
    return repr(v)


def _line(e: BaseException, name: str, code: str) -> str:
    """Where in the code `e` came from: its innermost line there, and the
    line's text (`line 9 (`base + 8`): `)."""
    n, tb = None, e.__traceback__
    while tb is not None:
        if tb.tb_frame.f_code.co_filename == name:
            n = tb.tb_lineno
        tb = tb.tb_next
    if n is None:
        return ""
    lines = code.splitlines()
    text = lines[n - 1].strip() if 0 < n <= len(lines) else ""
    where = f"{name} line {n}" if name != "<rda py>" else f"line {n}"
    return f"{where} (`{text}`): " if text else f"{where}: "


def _key(name: str) -> str:
    """A name as it is compared: any case, without `_` (`startEA` and
    `start_ea` are one)."""
    return name.lower().replace("_", "")


def _sig(qual: str, v) -> str:
    """`qual` with what it takes: `ida_funcs.get_func(ea: ea_t) -> func_t *`;
    a constant with its value."""
    if inspect.ismodule(v):
        return f"{qual} (module)"
    if inspect.isclass(v):
        return f"{qual} (class)"
    if callable(v):
        try:
            s = str(inspect.signature(v))
        except (TypeError, ValueError):
            return f"{qual}(…)"
        return qual + re.sub(r"\b(?:ida_\w+|idaapi|idc)\.", "", s.replace("'", "").replace('"', ""))
    if isinstance(v, int) and not isinstance(v, bool):
        return f"{qual} = {v:#x}" if v > 9 else f"{qual} = {v}"
    return f"{qual}: {type(v).__name__}"


def _close(name: str, names, cutoff: float = 0.7) -> list[str]:
    """The few of `names` nearest `name`, the same but for case and `_`
    first; a dotted one by its last part (`ida_funcs.get_func`: `get_func`)."""
    by = {}
    for n in names:
        by.setdefault(_key(n.rpartition(".")[2]), []).append(n)
    keys = difflib.get_close_matches(_key(name), by, n=3, cutoff=cutoff)
    return [n for k in keys for n in by[k]][:3]


def _public(o) -> list[str]:
    try:
        return [n for n in dir(o) if not n.startswith("_")]
    except Exception:  # noqa: BLE001 - an object that won't list itself
        return []


def _rda(text: str) -> str:
    """`text` with the package's own name as the code has it: `rda`."""
    return re.sub(rf"\b{__package__}\b", "rda", text)


def _importable(name: str) -> bool:
    import importlib.util

    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _dotted(n: str, ns: dict) -> tuple:
    """(`n`, what holds it, its name there)."""
    k, _, a = n.rpartition(".")
    return (n, ns[k], a) if k else (n, None, n)


def _near(e: BaseException, ns: dict) -> str | None:
    """For a name the code got wrong, the names near it with what they take,
    one a line: on the object for an `AttributeError`, in the namespace and
    its modules for a `NameError`."""
    name = getattr(e, "name", None)
    if not isinstance(name, str) or not name:
        return None
    if isinstance(e, AttributeError):
        o = getattr(e, "obj", None)
        if o is None:
            return None
        owner = _rda(o.__name__) if inspect.ismodule(o) else type(o).__name__
        hits = [(f"{owner}.{n}", o, n) for n in _close(name, _public(o))]
    elif isinstance(e, NameError):
        # A module's own name first (`get_func` → `ida_funcs.get_func`), idaapi's copies left out
        hits, seen = [], set()
        mods = [(k, m) for k, m in ns.items() if inspect.ismodule(m) and k != "idaapi"]
        for k, m in mods:
            if name in _public(m):
                v = getattr(m, name, None)
                if id(v) not in seen and not inspect.ismodule(v):
                    seen.add(id(v))
                    hits.append((f"{k}.{name}", m, name))
        if not hits:
            near = [k for k in ns if not k.startswith("_")]
            near += [f"{k}.{n}" for k, m in mods for n in _public(m) if not inspect.ismodule(getattr(m, n, None))]
            hits = [_dotted(n, ns) for n in _close(name, near, 0.8)]  # thousands of names: only near ones
        if not hits and _importable(name):
            return f"import {name} first: it is not one of the modules rda py imports"
    else:
        return None
    out = []
    for qual, o, n in hits[:3]:
        try:
            v = ns.get(n) if o is None else getattr(o, n)
        except Exception:  # noqa: BLE001 - a property that fails to read
            out.append(qual)
            continue
        out.append(_sig(qual, v))
    return "\n".join(out) or None


def _fresh(d: str) -> None:
    """Forget the modules imported from directory `d`: a script edited
    since runs as it is now. Not those another path led to, in a folder
    under it: a virtual environment's, rda's own."""
    import os
    import sys

    root = os.path.realpath(d)
    for name, mod in list(sys.modules.items()):
        at = os.path.join(root, *name.split("."))
        if os.path.realpath(getattr(mod, "__file__", None) or "").startswith((f"{at}.", f"{at}/__init__.")):
            del sys.modules[name]


def _said(args: dict) -> str:
    """The script by its file and arguments, code by its first line."""
    if args.get("file"):
        return shlex.join(["-F", args["file"], *(["--", *args["argv"]] if args.get("argv") else [])])
    lines = [line.strip() for line in (args.get("code") or "").splitlines() if line.strip()] or [""]
    return shlex.quote(lines[0]) + (" …" if len(lines) > 1 else "")


@command("py")
def py(args: dict) -> dict:
    """`args` and `sys.argv[1:]` hold the words after `--` (sys.argv[0]:
    the file, as Python has it; the worker's own is put back after).
    `paths`: the workspace's script directory, which the code imports
    from while it runs (its modules imported anew each time): after
    Python's own modules, for a folder from elsewhere may bring a json.py.
    `cwd`: the folder it runs in, the caller's."""
    import os
    import sys

    code = args.get("code") or ""
    name = args.get("file") or "<rda py>"
    try:
        tree = ast.parse(code, name)
    except SyntaxError as e:
        raise err.bad_args(f"line {e.lineno}: {e.msg}") from None
    last = None
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        last = ast.Expression(tree.body.pop().value)
    ns = namespace()
    ns["args"] = list(args.get("argv") or [])
    if args.get("file"):
        ns["__file__"] = args["file"]
    argv, sys.argv = sys.argv, [name, *ns["args"]]
    added = [p for p in args.get("paths") or [] if p not in sys.path]
    for p in args.get("paths") or []:
        _fresh(p)
    sys.path += added
    there = os.getcwd()
    unsaved.add(f"py {_said(args)}", sure=False)
    try:
        os.chdir(args.get("cwd") or there)
        with keeper.telling(unsaved.sure), hooks.script():
            exec(compile(tree, name, "exec"), ns)  # noqa: S102 - the user's own code, in their database
            value = eval(compile(last, name, "eval"), ns) if last is not None else None  # noqa: S307
    except err.Err as e:
        e.msg = _line(e, name, code) + e.msg
        raise
    except Exception as e:  # noqa: BLE001 - the code's own failure, at its line
        msg = f"{_line(e, name, code)}{type(e).__name__}: {_rda(str(e))}"
        raise err.Err("py_raised", msg, _near(e, ns)) from None
    finally:
        os.chdir(there)
        sys.argv = argv
        for p in added:
            sys.path.remove(p)
    value = _jsonable(value)
    if isinstance(value, list) and value and all(isinstance(x, dict) for x in value):
        return {"rows": value, "total": len(value)}
    if isinstance(value, dict):
        return {"data": value}
    if value is None:
        return {"text": ""}
    return {"value": value}
