"""Tags: words on addresses, to track work (`decoded`, `todo`): `tag add`,
`tag rm`, `tag ls`; `fn ls` rows carry them (`-f 'tags = decoded'`,
`-f 'NOT tags'`). Kept in the database (netnode `$ rda tags`), so `rda
undo` reverts them and the GUI's database has them."""

import re

import ida_netnode

from . import err, fmt, ida, names, target
from .edit import exact, point
from .registry import command

NODE = "$ rda tags"
_TAG = re.compile(r"^[\w.:+\-/]+$")


def of(ea: int) -> list[str]:
    n = ida.node(NODE)
    if n is None:
        return []
    s = n.supstr(ea, "T")
    return s.split(",") if s else []


def all_tags():
    """(address, tags) of every tagged address, in address order."""
    n = ida.node(NODE)
    if n is None:
        return
    ea = n.supfirst("T")
    while ea != ida_netnode.BADNODE:
        s = n.supstr(ea, "T")
        if s:
            yield ea, s.split(",")
        ea = n.supnext(ea, "T")


def _set(ea: int, ts: list[str]) -> None:
    n = ida.node(NODE, create=True)
    if ts:
        n.supset(ea, ",".join(ts), "T")
    else:
        n.supdel(ea, "T")


def _words(ts: list[str]) -> list[str]:
    out = []
    for t in ts:
        t = t.strip()
        if not _TAG.match(t):
            raise err.bad_args(f"bad tag {t!r}", "a tag is one word: letters, digits, _ . : + - /")
        if t not in out:
            out.append(t)
    return out


def _row(ea: int) -> dict:
    return fmt.row({"address": fmt.addr(ea), "loc": names.loc(ea), "tags": of(ea)})


@command("tag_add")
def tag_add(args: dict) -> dict:
    ea = exact(args["target"])
    new = _words(args["tags"])
    have = of(ea)
    point(f"tag add {names.loc(ea)} {' '.join(new)}")
    _set(ea, have + [t for t in new if t not in have])
    return {"data": _row(ea)}


@command("tag_rm")
def tag_rm(args: dict) -> dict:
    ea = exact(args["target"])
    have = of(ea)
    gone = _words(args.get("tags") or []) or have
    missing = [t for t in gone if t not in have]
    if missing:
        raise err.not_found(
            f"{target.shown(args['target'], ea)} has no tag {', '.join(missing)}",
            f"its tags: {', '.join(have)}" if have else "it has none",
        )
    point(f"tag rm {names.loc(ea)} {' '.join(gone)}")
    _set(ea, [t for t in have if t not in gone])
    return {"data": _row(ea)}


@command("tag_ls")
def tag_ls(args: dict) -> dict:
    """Tagged addresses; `tag`: those with it."""
    want = (args.get("tag") or "").strip()
    rows = (_row(ea) for ea, ts in all_tags() if not want or want in ts)
    return fmt.rows(rows, args, field="loc")
