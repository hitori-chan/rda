//! Tables that fit the terminal, and one object's keys and values.

use std::fmt::Write as _;

use rda_common::filter::is_blank;
use serde_json::Value as Json;

use super::text::{display_into, push_spaces};
use super::union_keys;

/// Columns of the terminal stdout is, if it is one: tables fit it.
fn term_width() -> Option<usize> {
    use std::io::IsTerminal;
    if !std::io::stdout().is_terminal() {
        return None;
    }
    // SAFETY: TIOCGWINSZ writes one winsize for a terminal descriptor.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if r == 0 && ws.ws_col > 0 {
        return Some(usize::from(ws.ws_col));
    }
    // A terminal that reports no size (a bare pty): $COLUMNS, as shells set.
    std::env::var("COLUMNS")
        .ok()?
        .parse()
        .ok()
        .filter(|&c| c > 0)
}

/// `s` cut to `w` columns, the cut marked with `…`.
fn clip(s: &str, w: usize) -> String {
    if width(s) <= w {
        return s.to_string();
    }
    let mut out: String = s.chars().take(w.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Narrow the widest text columns until the line fits `max` columns (never
/// below `FLOOR` or the header): long strings, signatures and comments get
/// clipped, addresses and numbers keep their width.
fn fit(widths: &mut [usize], cols: &[String], numeric: &[bool], max: usize) {
    const FLOOR: usize = 16;
    let total = |w: &[usize]| w.iter().sum::<usize>() + 2 * w.len().saturating_sub(1);
    let floor = |i: usize| FLOOR.max(width(&cols[i]));
    loop {
        let over = total(widths).saturating_sub(max);
        let mut cand: Vec<usize> = (0..widths.len())
            .filter(|&i| !numeric[i] && widths[i] > floor(i))
            .collect();
        if over == 0 || cand.is_empty() {
            return;
        }
        cand.sort_by_key(|&i| std::cmp::Reverse(widths[i]));
        let i = cand[0];
        // Down to the next widest column (or the floor), at most the excess.
        let next = cand.get(1).map_or(0, |&j| widths[j]).max(floor(i));
        widths[i] -= over.min(widths[i] - next).max(1);
    }
}

/// Display width (chars, not bytes, so non-ASCII text aligns).
fn width(s: &str) -> usize {
    s.chars().count()
}

/// Fields that lead human layouts, in this order.
const LEADING: [&str; 2] = ["address", "name"];

/// Columns for human layouts: those `asked` for, or `address`, `name`, then
/// the rows' own field order (first seen); a column blank in every row is
/// dropped.
fn human_columns(rows: &[Json], asked: &[String]) -> Vec<String> {
    let filled = |k: &String| {
        rows.iter()
            .any(|r| r.get(k.as_str()).is_some_and(|v| !is_blank(v)))
    };
    if !asked.is_empty() {
        return asked.iter().filter(|k| filled(k)).cloned().collect();
    }
    let keys = union_keys(rows);
    let (mut cols, rest): (Vec<String>, Vec<String>) = keys
        .into_iter()
        .filter(filled)
        .partition(|k| LEADING.contains(&k.as_str()));
    cols.sort_by_key(|k| LEADING.iter().position(|l| l == k));
    cols.extend(rest);
    cols
}

/// Aligned columns under a header, two spaces apart; numeric columns are
/// right-aligned. Deterministic.
pub(super) fn render_table(rows: &[Json], asked: &[String]) -> String {
    if rows.is_empty() {
        return "no results\n".into();
    }
    let mut out = String::new();
    write_table(&mut out, rows, asked, term_width(), "");
    out
}

/// The table's lines, each after `indent`, appended to `out`; `max`: fit
/// that many columns. Every cell's text goes in one buffer, its end and
/// width beside it: no allocation per cell or line.
fn write_table(
    out: &mut String,
    rows: &[Json],
    asked: &[String],
    max: Option<usize>,
    indent: &str,
) {
    let cols = human_columns(rows, asked);
    let objects: Vec<&serde_json::Map<String, Json>> =
        rows.iter().filter_map(Json::as_object).collect();
    let numeric: Vec<bool> = cols
        .iter()
        .map(|k| {
            objects
                .iter()
                .filter_map(|m| m.get(k).filter(|v| !is_blank(v)))
                .all(Json::is_number)
        })
        .collect();
    let mut widths: Vec<usize> = cols.iter().map(|k| width(k)).collect();
    let mut text = String::new();
    let mut cells: Vec<(usize, usize)> = Vec::with_capacity(objects.len() * cols.len());
    for m in &objects {
        for (c, k) in cols.iter().enumerate() {
            let start = text.len();
            if let Some(v) = m.get(k).filter(|v| !is_blank(v)) {
                display_into(&mut text, v);
            }
            let w = width(&text[start..]);
            widths[c] = widths[c].max(w);
            cells.push((text.len(), w));
        }
    }
    if let Some(max) = max {
        fit(&mut widths, &cols, &numeric, max);
    }
    let line = |out: &mut String, cells: &mut dyn Iterator<Item = (&str, usize)>| {
        out.push_str(indent);
        let start = out.len();
        for (i, (cell, w)) in cells.enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let clipped = (w > widths[i]).then(|| clip(cell, widths[i]));
            let pad = widths[i] - w.min(widths[i]);
            let cell = clipped.as_deref().unwrap_or(cell);
            if numeric[i] {
                push_spaces(out, pad);
                out.push_str(cell);
            } else {
                out.push_str(cell);
                push_spaces(out, pad);
            }
        }
        let kept = out[start..].trim_end().len();
        out.truncate(start + kept);
        out.push('\n');
    };
    if !cols.is_empty() {
        line(out, &mut cols.iter().map(|k| (k.as_str(), width(k))));
    }
    let mut start = 0;
    for row in cells.chunks(cols.len().max(1)).take(objects.len()) {
        line(
            out,
            &mut row.iter().map(|&(end, w)| {
                let cell = &text[start..end];
                start = end;
                (cell, w)
            }),
        );
    }
    // Rows that are not objects print as they are.
    for r in rows.iter().filter(|r| !r.is_object()) {
        out.push_str(indent);
        display_into(out, r);
        out.push('\n');
    }
}

/// The table's lines (tests read them one by one).
#[cfg(test)]
fn table_lines(rows: &[Json], max: Option<usize>) -> Vec<String> {
    let mut out = String::new();
    write_table(&mut out, rows, &[], max, "");
    out.lines().map(str::to_string).collect()
}

/// One object as `key  value` lines (blank values skipped). A list of
/// objects becomes an indented table under its key; a nested object, one
/// `k=v` line.
#[must_use]
pub fn render_object(map: &serde_json::Map<String, Json>) -> String {
    let fields: Vec<(&String, &Json)> = map.iter().filter(|(_, v)| !is_blank(v)).collect();
    let w = fields.iter().map(|(k, _)| width(k)).max().unwrap_or(0);
    let mut out = String::new();
    for (k, v) in fields {
        match v {
            Json::Array(items) if items.iter().all(Json::is_object) => {
                out.push_str(k);
                out.push('\n');
                write_table(
                    &mut out,
                    items,
                    &[],
                    term_width().map(|w| w.saturating_sub(2)),
                    "  ",
                );
            }
            Json::Object(o) => {
                let _ = write!(out, "{k:<w$}  ");
                for (i, (a, x)) in o.iter().filter(|(_, x)| !is_blank(x)).enumerate() {
                    if i > 0 {
                        out.push_str("  ");
                    }
                    out.push_str(a);
                    out.push('=');
                    display_into(&mut out, x);
                }
                out.push('\n');
            }
            // a list reads `a, b` as display prints it
            other => {
                let _ = write!(out, "{k:<w$}  ");
                display_into(&mut out, other);
                out.push('\n');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{Format, render};
    use serde_json::json;

    #[test]
    fn table_drops_blank_columns_and_right_aligns_numbers() {
        let rows = vec![
            json!({"name": "main", "address": "00401000", "size": 78, "tags": []}),
            json!({"name": "f", "address": "00401100", "size": 5, "tags": [], "note": null}),
        ];
        let out = render(&rows, Format::Table).unwrap();
        assert_eq!(
            out,
            "address   name  size\n00401000  main    78\n00401100  f        5\n"
        );
    }

    #[test]
    fn object_view_lists_keys_and_nested_rows() {
        let v = json!({"name": "pt", "size": 8, "tags": [], "fields": [
            {"name": "x", "type": "int", "offset": "0x0"},
            {"name": "y", "type": "int", "offset": "0x4"}]});
        let out = render_object(v.as_object().unwrap());
        assert_eq!(
            out,
            "name    pt\nsize    8\nfields\n  name  type  offset\n  x     int   0x0\n  y     int   0x4\n"
        );
    }

    #[test]
    fn table_fits_the_terminal_by_clipping_text() {
        let rows = vec![
            json!({"address": "00401000", "value": "x".repeat(100), "size": 100}),
            json!({"address": "00401100", "value": "short", "size": 6}),
        ];
        let lines = table_lines(&rows, Some(60));
        assert!(lines.iter().all(|l| width(l) <= 60), "{lines:#?}");
        assert!(
            lines[1].contains('…') && lines[1].ends_with("100"),
            "{}",
            lines[1]
        );
        assert!(lines[2].contains("short"));
        // Too narrow to fit: text stops at the floor, nothing else shrinks.
        let lines = table_lines(&rows, Some(10));
        assert!(
            lines[1].starts_with("00401000  xxxxxxxxxxxxxxx…"),
            "{}",
            lines[1]
        );
        // No terminal: nothing is clipped.
        assert!(!table_lines(&rows, None)[1].contains('…'));
    }

    #[test]
    fn object_cells_read_by_their_name() {
        let rows = vec![json!({"address": "1", "refs": [
            {"from": "0040", "loc": "main+0x4", "type": "DATA"},
            {"from": "0050", "type": "READ"}
        ]})];
        let lines = table_lines(&rows, None);
        assert!(
            lines[1].ends_with("main+0x4, from=0050 type=READ"),
            "{}",
            lines[1]
        );
    }

    #[test]
    fn table_aligns_non_ascii_by_chars() {
        let rows = vec![
            json!({"name": "é", "kind": "x"}),
            json!({"name": "ab", "kind": "y"}),
        ];
        let out = render(&rows, Format::Table).unwrap();
        let col: Vec<usize> = out
            .lines()
            .map(|l| l.chars().count() - l.split_whitespace().last().unwrap().chars().count())
            .collect();
        assert!(col.windows(2).all(|w| w[0] == w[1]), "{out}");
    }
}
