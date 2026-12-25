#!/usr/bin/env python
"""Draw the docs' charts from research.json, and the README's terminal from
demo.txt: `python docs/img/charts.py`.

Standard library only. Each chart is an SVG with its light and dark colours
(prefers-color-scheme), a transparent background and a value label on every
mark, so it reads on GitHub's light and dark pages and without colour.
"""

import json
import math
import pathlib
from xml.sax.saxutils import escape

HERE = pathlib.Path(__file__).resolve().parent
W = 720
FONT = 'system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif'

STYLE = f"""<style>
text {{ font-family: {FONT}; }}
.title {{ font-size: 15px; font-weight: 600; fill: #0b0b0b; }}
.sub {{ font-size: 12px; fill: #52514e; }}
.lab {{ font-size: 12px; fill: #0b0b0b; }}
.val {{ font-size: 12px; fill: #52514e; }}
.axis {{ font-size: 11px; fill: #898781; }}
.base {{ stroke: #c3c2b7; stroke-width: 1; }}
.link {{ stroke: #c3c2b7; stroke-width: 2; }}
.track {{ fill: #e1e0d9; }}
.s1 {{ fill: #2a78d6; }} .s2 {{ fill: #eb6834; }} .s3 {{ fill: #1baf7a; }}
@media (prefers-color-scheme: dark) {{
  .title, .lab {{ fill: #f0efec; }}
  .sub, .val {{ fill: #c3c2b7; }}
  .base {{ stroke: #383835; }}
  .link {{ stroke: #52514e; }}
  .track {{ fill: #383835; }}
  .s1 {{ fill: #3987e5; }} .s2 {{ fill: #d95926; }} .s3 {{ fill: #199e70; }}
}}
</style>"""


def svg(h, body, title):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{h}" '
        f'viewBox="0 0 {W} {h}" role="img" aria-label="{escape(title)}">\n'
        f"<title>{escape(title)}</title>\n{STYLE}\n{body}\n</svg>\n"
    )


def text(x, y, s, cls, anchor="start"):
    return f'<text x="{x:.1f}" y="{y:.1f}" class="{cls}" text-anchor="{anchor}">{escape(str(s))}</text>'


def bar_h(x, y, w, h, cls, r=4):
    """A horizontal bar standing on x, its far end rounded."""
    if w <= 0:
        return ""
    r = min(r, w, h / 2)
    return (
        f'<path class="{cls}" d="M{x:.1f},{y:.1f} h{w - r:.1f} '
        f"a{r},{r} 0 0 1 {r},{r} v{h - 2 * r:.1f} a{r},{r} 0 0 1 {-r},{r} "
        f'h{-(w - r):.1f} z"/>'
    )


def head(title, sub):
    return [text(16, 24, title, "title"), text(16, 42, sub, "sub")]


def num(v):
    return f"{v:,}"


def legend(keys):
    """A swatch and a name for each (class, name), under the title."""
    out, x = [], 16
    for cls, lab in keys:
        out.append(f'<rect class="{cls}" x="{x:.1f}" y="54" width="12" height="12" rx="2"/>')
        out.append(text(x + 18, 64, lab, "lab"))
        x += 34 + 6.2 * len(lab)
    return out


def grouped_hbars(name, title, sub, series, groups, label_w=200):
    """A few series side by side in each group, a legend above; the first
    group's bars also carry their series' names."""
    top, bar, gap, group_gap = 80, 16, 2, 14
    n = len(series)
    group_h = n * bar + (n - 1) * gap
    h = top + len(groups) * (group_h + group_gap) + 16
    x0, x1 = 16 + label_w, W - 150
    vmax = max(max(g["values"]) for g in groups)
    out = head(title, sub)
    out += legend([(f"s{i + 1}", lab) for i, lab in enumerate(series)])
    for gi, g in enumerate(groups):
        y = top + gi * (group_h + group_gap)
        out.append(text(x0 - 10, y + group_h / 2 + 4, g["label"], "lab", "end"))
        for si, v in enumerate(g["values"]):
            by = y + si * (bar + gap)
            w = (x1 - x0) * v / vmax
            out.append(bar_h(x0, by, w, bar, f"s{si + 1}"))
            lab = f"{num(v)}  {series[si]}" if gi == 0 else num(v)
            out.append(text(x0 + w + 6, by + bar / 2 + 4, lab, "val"))
    out.append(f'<line class="base" x1="{x0}" y1="{top - 4}" x2="{x0}" y2="{h - 12}"/>')
    (HERE / f"{name}.svg").write_text(svg(h, "\n".join(out), title))


def meters(name, title, sub, keys, groups, label_w=200):
    """Counts out of their own totals, on one scale: each bar on a grey
    track as long as its total. `keys`: the legend; `groups`: rows of label,
    class, value, total and a note."""
    top, bar, gap, group_gap = 80, 16, 4, 14
    x0, x1 = 16 + label_w, W - 190
    vmax = max(r["of"] for g in groups for r in g)
    out = head(title, sub) + legend(keys)
    y = top
    for g in groups:
        for r in g:
            w, all_w = ((x1 - x0) * r[k] / vmax for k in ("value", "of"))
            out.append(text(x0 - 10, y + bar / 2 + 4, r["label"], "lab", "end"))
            out.append(bar_h(x0, y, all_w, bar, "track"))
            out.append(bar_h(x0, y, w, bar, r["class"]))
            v = f"{num(r['value'])} of {num(r['of'])}" + (f"; {r['note']}" if "note" in r else "")
            out.append(text(x0 + all_w + 6, y + bar / 2 + 4, v, "val"))
            y += bar + gap
        y += group_gap
    out.append(f'<line class="base" x1="{x0}" y1="{top - 4}" x2="{x0}" y2="{y - group_gap}"/>')
    (HERE / f"{name}.svg").write_text(svg(y, "\n".join(out), title))


def duration(s):
    return f"{s:g} s" if s >= 0.1 else f"{s * 1000:g} ms"


def dumbbells(name, title, sub, series, rows, label_w=274):
    """Two times a row, [low, high] seconds each, on a log scale from 1 ms: a
    mark as wide as its range, the time beside it."""
    top, row_h = 84, 28
    x0, x1 = 16 + label_w, W - 16
    low, high = 1e-3, 1e3

    def x(s):
        return x0 + (x1 - x0) * math.log(s / low) / math.log(high / low)

    end = top + len(rows) * row_h
    out = head(title, sub) + legend([("s2", series[0]), ("s1", series[1])])
    out.append(f'<line class="base" x1="{x0}" y1="{end}" x2="{x1}" y2="{end}"/>')
    for tick in (1e-3, 1e-2, 1e-1, 1, 1e1, 1e2, 1e3):
        out.append(f'<line class="base" x1="{x(tick):.1f}" y1="{end}" x2="{x(tick):.1f}" y2="{end + 5}"/>')
        side = {low: "start", high: "end"}.get(tick, "middle")
        out.append(text(x(tick), end + 18, duration(tick), "axis", side))
    for i, r in enumerate(rows):
        y = top + i * row_h + row_h / 2
        out.append(text(x0 - 24, y + 4, r["label"], "lab", "end"))
        out.append(f'<line class="link" x1="{x(r["next"][1]):.1f}" y1="{y}" x2="{x(r["first"][0]):.1f}" y2="{y}"/>')
        for cls, (a, b), side in (("s2", r["first"], 1), ("s1", r["next"], -1)):
            left, right = x(a) - 5, x(b) + 5
            out.append(
                f'<rect class="{cls}" x="{left:.1f}" y="{y - 5}" width="{right - left:.1f}" height="10" rx="5"/>'
            )
            v = duration(a) if a == b else f"{duration(a).split()[0]}–{duration(b)}"
            out.append(text(right + 6, y + 4, v, "val") if side > 0 else text(left - 6, y + 4, v, "val", "end"))
    (HERE / f"{name}.svg").write_text(svg(end + 30, "\n".join(out), title))


TERMINAL = """<style>
text { font: 13px ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace;
  white-space: pre; fill: #c9d1d9; }
.prompt { fill: #7ee787; } .cmd { fill: #ffffff; font-weight: 600; } .bar { fill: #8b949e; }
</style>"""


def terminal(name, title, session):
    """A dark terminal window holding `session`, what rda printed as it
    printed it; a line starting with `$ ` is a command. Each line's length is
    set, so columns line up in whatever monospace font the reader has."""
    cw, lh, pad, top = 7.8, 20, 22, 40
    rows = session.rstrip("\n").split("\n")
    w = round(max(map(len, rows)) * cw) + 2 * pad
    h = top + len(rows) * lh + pad

    def span(x, y, s, cls):
        n = len(s) * cw
        return f'<text x="{x:.1f}" y="{y}" class="{cls}" textLength="{n:.1f}" xml:space="preserve">{escape(s)}</text>'

    out = [
        f'<rect x=".5" y=".5" width="{w - 1}" height="{h - 1}" rx="10" fill="#0d1117" stroke="#30363d"/>',
        *(
            f'<circle cx="{pad + i * 20}" cy="20" r="6" fill="{c}"/>'
            for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840"))
        ),
        f'<text x="{w / 2:.1f}" y="24.5" class="bar" text-anchor="middle">{escape(title)}</text>',
    ]
    for i, row in enumerate(rows):
        y = top + 17 + i * lh
        if row.startswith("$ "):
            out += [span(pad, y, "$", "prompt"), span(pad + 2 * cw, y, row[2:], "cmd")]
        elif row:
            lead = len(row) - len(row.lstrip())
            out.append(span(pad + lead * cw, y, row.lstrip(), "out"))
    (HERE / f"{name}.svg").write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" '
        f'aria-label="{escape(title)}">\n<title>{escape(title)}</title>\n{TERMINAL}\n' + "\n".join(out) + "\n</svg>\n"
    )


def main():
    terminal("demo", "rda", (HERE / "demo.txt").read_text())

    r = json.loads((HERE / "research.json").read_text())
    v = r["virtual_calls"]
    grouped_hbars(
        "research-virtual",
        "Virtual calls found and named in AGXG15C",
        "rda against tools that follow only the immediate form of a slot's offset",
        v["series"],
        v["groups"],
        label_w=180,
    )
    g = r["go_parameters"]
    meters(
        "research-go",
        "Go functions whose C has the parameters their code stores",
        "goclient, each function decompiled once, plain IDA 9.5 against rda's go pass",
        [("s1", "right, with rda"), ("s2", "right, plain IDA"), ("track", "the other functions decompiled")],
        g["groups"],
        label_w=130,
    )
    f = r["first_search"]
    dumbbells(
        "research-first",
        "The first search of a kind, and the next",
        "Time on a log scale; a mark is as wide as the range measured",
        f["series"],
        f["rows"],
    )


if __name__ == "__main__":
    main()
