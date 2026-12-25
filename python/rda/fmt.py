"""One form per kind of number: addresses `fffffe0007c4e0b0` (at least 8
digits), offsets and values `0x…`, sizes and counts decimal. Rows leave out
null, empty and false fields."""

import shlex


def addr(ea: int) -> str:
    return f"{ea:08x}"


def hx(v: int) -> str:
    """An offset or value: `0x10`, `-0x10`."""
    return f"-{-v:#x}" if v < 0 else f"{v:#x}"


def word(s: str) -> str:
    """A name in a command a message suggests, as a shell reads it back:
    `Ring<int>::push` quoted."""
    return shlex.quote(s)


def row(d: dict) -> dict:
    return {k: v for k, v in d.items() if v is not None and v != "" and v is not False and v != [] and v != {}}


def _matcher(args: dict):
    """The CLI's pushdown as a test of a row's text: `filter` (contained,
    any case) or `filter_regex` (searched, any case); None for neither. A
    regular expression Python can't compile matches everything: the CLI's
    own filter, authoritative, still runs."""
    import re

    if sub := (args.get("filter") or "").lower():
        return lambda text: sub in str(text).lower()
    if rx := args.get("filter_regex"):
        try:
            r = re.compile(rx, re.IGNORECASE)
        except re.error:
            return None
        return lambda text: r.search(str(text)) is not None
    return None


def rows(items, args: dict, field: str = "name", scan: bool = False, key=None, make=None):
    """A list reply from `items` (rows, in order): the CLI's pushdown
    (`filter`: `field` contains it, case-insensitive; `filter_regex`:
    matches it, `_matcher`), then `offset` and
    `limit` (0 = all), and the total that matched; a row with an `address`
    gets its `image` in a kernelcache. `scan`: `items` is a search that may
    go on for long; stop once the page is full, without a total (`--count`
    still counts them all). `make`: `items` are handles made into rows
    only for the page, `key(item)` the text the pushdown reads."""
    from .ida import image

    match = _matcher(args)
    offset = int(args.get("offset") or 0)
    limit = int(args.get("limit") or 0)
    count_only = bool(args.get("count_only"))
    out, total = [], 0
    for it in items:
        r = it if make is None else None
        if match:
            if key is not None:
                text = key(it)
            else:
                r = r if r is not None else make(it)
                text = r.get(field, "")
            if not match(text):
                continue
        total += 1
        if total <= offset:
            continue
        if count_only or (limit and len(out) >= limit):
            if scan and not count_only:
                return {"rows": out, "truncated": True}
            continue
        if r is None:
            r = make(it)
        if "image" not in r and isinstance(r.get("address"), str):  # a kernelcache's: whose it is
            img = image(int(r["address"], 16))
            if img:
                r["image"] = img
        out.append(r)
    if count_only:
        return {"total": total, "count_only": True}
    reply = {"rows": out, "total": total}
    if limit and total - offset > limit:
        reply["truncated"] = True
    return reply


def page(items, args: dict, key) -> list:
    """The items `rows(items, args, key=key, make=…)` makes rows of: what a
    command prepares before it answers (none for a count)."""
    match = _matcher(args)
    offset = int(args.get("offset") or 0)
    limit = int(args.get("limit") or 0)
    if args.get("count_only"):
        return []
    out, total = [], 0
    for it in items:
        if match and not match(key(it)):
            continue
        total += 1
        if total <= offset:
            continue
        if limit and len(out) >= limit:
            break
        out.append(it)
    return out


def text(s: str) -> str:
    """Text from the binary for a JSON reply: unpaired surrogates and the
    like would make it invalid."""
    return s.encode("utf-8", "replace").decode("utf-8")
