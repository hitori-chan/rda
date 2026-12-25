//! Output formats: rows as a table, compact lines, JSON, CSV, ids, a tree, C
//! or assembly.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::Value as Json;

use crate::error::{Error, Result};
use crate::session::{obeyed, push_obeyed};

/// `-o`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Table,
    Compact,
    Json,
    Jsonl,
    Csv,
    Tsv,
    Ids,
    Tree,
    C,
    Asm,
}

const FORMATS: [(&str, Format); 10] = [
    ("table", Format::Table),
    ("compact", Format::Compact),
    ("json", Format::Json),
    ("jsonl", Format::Jsonl),
    ("csv", Format::Csv),
    ("tsv", Format::Tsv),
    ("ids", Format::Ids),
    ("tree", Format::Tree),
    ("c", Format::C),
    ("asm", Format::Asm),
];

impl Format {
    /// A format by its name, in any case.
    pub fn parse(name: &str) -> Result<Format> {
        let lower = name.to_ascii_lowercase();
        let lower = match lower.as_str() {
            "ndjson" => "jsonl",
            "code" => "c",
            "assembly" => "asm",
            "count" => {
                return Err(Error::Usage(
                    "--count prints how many rows there are".into(),
                ));
            }
            other => other,
        };
        (FORMATS.iter().find(|(n, _)| *n == lower))
            .map(|&(_, format)| format)
            .ok_or_else(|| Error::Format(name.into()))
    }

    /// Every format's name.
    #[must_use]
    pub fn all() -> [&'static str; 10] {
        FORMATS.map(|(name, _)| name)
    }

    /// The format when none is asked for.
    #[must_use]
    pub fn auto(terminal: bool) -> Format {
        if terminal {
            Format::Table
        } else {
            Format::Compact
        }
    }

    /// For people: a terminal's, and a pipe's compact rows.
    #[must_use]
    pub fn is_human(self) -> bool {
        matches!(self, Format::Table | Format::Compact)
    }
}

/// The rows as text.
pub fn render(rows: &[Json], format: Format) -> Result<String> {
    render_fields(rows, &[], format)
}

/// The rows as text; `asked`: the fields of `--fields`, whose order the
/// columns have (empty: the rows' own).
pub fn render_fields(rows: &[Json], asked: &[String], format: Format) -> Result<String> {
    let json = |e: serde_json::Error| Error::Other(format!("write JSON: {e}"));
    Ok(match format {
        Format::Table => render_table(rows, asked),
        Format::Compact => render_compact(rows, !asked.is_empty()),
        Format::Json => serde_json::to_string_pretty(rows).map_err(json)? + "\n",
        Format::Jsonl => {
            let mut out = Vec::new();
            for r in rows {
                serde_json::to_writer(&mut out, r).map_err(json)?;
                out.push(b'\n');
            }
            String::from_utf8(out).map_err(|e| Error::Other(format!("write JSON: {e}")))?
        }
        Format::Csv => render_delimited(rows, asked, ','),
        Format::Tsv => render_delimited(rows, asked, '\t'),
        Format::Ids => {
            let mut out = String::new();
            for r in rows {
                push_ids(&mut out, r);
            }
            out
        }
        Format::Tree => render_tree(rows)?,
        Format::C => render_c(rows),
        Format::Asm => render_asm(rows),
    })
}

/// A row's id on a line of its own: an object's, by the field that names it (of
/// a list, each item's), or the plain value.
fn push_ids(out: &mut String, row: &Json) {
    fn push_id(out: &mut String, id: &Json) {
        match id {
            Json::Object(m) => {
                let named = ["address", "name", "id"].iter().find_map(|k| m.get(*k));
                if let Some(id) = named.or_else(|| m.values().next()) {
                    push_id(out, id);
                }
            }
            Json::Array(items) => items.iter().for_each(|x| push_id(out, x)),
            id => {
                display_into(out, id);
                out.push('\n');
            }
        }
    }
    if row.is_object() {
        push_id(out, row);
    } else {
        out.push_str(&json_str(row));
        out.push('\n');
    }
}

/// A value as plain text, for a cell; a list reads `[a, b]`.
fn json_str(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        Json::Array(items) => {
            let items: Vec<String> = items.iter().map(json_str).collect();
            format!("[{}]", items.join(", "))
        }
        other => other.to_string(),
    }
}

/// Nothing worth a cell.
pub(crate) fn is_blank(v: &Json) -> bool {
    match v {
        Json::Null => true,
        Json::String(s) => s.is_empty(),
        Json::Array(a) => a.is_empty(),
        Json::Object(m) => m.is_empty(),
        _ => false,
    }
}

/// Column set: union of keys in first-seen order (heterogeneous rows keep
/// all columns).
fn union_keys(rows: &[Json]) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut last: Option<&serde_json::Map<String, Json>> = None;
    for r in rows {
        if let Json::Object(map) = r {
            // most rows have the fields of the one before: nothing to hash
            if last.is_some_and(|l| same_keys(l.keys(), map)) {
                continue;
            }
            for k in map.keys() {
                if seen.insert(k.as_str()) {
                    keys.push(k.clone());
                }
            }
            last = Some(map);
        }
    }
    keys
}

/// `map` has these keys, in this order, and no others.
fn same_keys<'a>(
    keys: impl ExactSizeIterator<Item = &'a String>,
    map: &serde_json::Map<String, Json>,
) -> bool {
    keys.len() == map.len() && keys.eq(map.keys())
}

/// A JSON number as serde_json prints it; integers without `fmt`.
fn push_number(out: &mut String, n: &serde_json::Number) {
    if let Some(u) = n.as_u64() {
        out.push_str(u.format_into(&mut core::fmt::NumBuffer::new()));
    } else if let Some(i) = n.as_i64() {
        out.push_str(i.format_into(&mut core::fmt::NumBuffer::new()));
    } else {
        let _ = write!(out, "{n}");
    }
}

/// `n` spaces appended to `out`.
fn push_spaces(out: &mut String, mut n: usize) {
    const SPACES: &str = "                                                                ";
    while n > 0 {
        let k = n.min(SPACES.len());
        out.push_str(&SPACES[..k]);
        n -= k;
    }
}

/// Make text safe for a terminal: control characters (ESC, newlines, C1,
/// DEL…) from binary-derived strings are shown as escapes instead of being
/// interpreted — a hostile binary must not drive the user's terminal, and a
/// newline must not break a table row.
fn escape_controls(s: String) -> String {
    if !has_control(&s) {
        return s;
    }
    let mut out = String::with_capacity(s.len() + 8);
    push_escaped(&mut out, &s);
    out
}

/// `s` holds a character a terminal obeys (`session::obeyed`). Every cell
/// goes through this: the bytes are read 16 at a time, without an early
/// exit, so the compiler makes SIMD compares of them; only text with a byte
/// that may start one (below 0x20, 0x7F, 0xC2, which starts C1's and some
/// Latin-1 letters, or 0xE2, the direction marks' and much punctuation's)
/// is read char by char.
fn has_control(s: &str) -> bool {
    let suspect = |b: u8| (b < 0x20) | (b == 0x7f) | (b == 0xc2) | (b == 0xe2);
    let (chunks, rest) = s.as_bytes().as_chunks::<16>();
    let maybe = chunks
        .iter()
        .any(|c| c.iter().fold(false, |any, &b| any | suspect(b)))
        || rest.iter().any(|&b| suspect(b));
    maybe && s.chars().any(obeyed)
}

/// `s` appended to `out`, its control characters escaped
/// (`escape_controls`).
fn push_escaped(out: &mut String, s: &str) {
    if !has_control(s) {
        out.push_str(s);
        return;
    }
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if obeyed(c) => push_obeyed(out, c),
            c => out.push(c),
        }
    }
}

/// Cell text for human (terminal) formats; a list reads `a, b`; an object,
/// by what names it (`loc`, `name` or `address`: a reference reads
/// `main+0x1c`), else as `k=v` pairs.
fn display(v: &Json) -> String {
    let mut s = String::new();
    display_into(&mut s, v);
    s
}

/// `display`, appended to `out`.
fn display_into(out: &mut String, v: &Json) {
    match v {
        Json::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                display_into(out, x);
            }
        }
        Json::Object(m) => {
            if let Some(v) = ["loc", "name", "address"]
                .iter()
                .find_map(|k| m.get(*k).filter(|v| !is_blank(v)))
            {
                display_into(out, v);
                return;
            }
            for (i, (k, v)) in m.iter().filter(|(_, v)| !is_blank(v)).enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                out.push_str(k);
                out.push('=');
                display_into(out, v);
            }
        }
        Json::String(s) => push_escaped(out, s),
        Json::Number(n) => push_number(out, n),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Null => out.push_str("null"),
    }
}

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

/// A moment as people read it, in local time: `2026-10-08 12:30`.
#[must_use]
pub fn local_time(t: std::time::SystemTime) -> String {
    let secs = t
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let secs = i64::try_from(secs).unwrap_or(0);
    // SAFETY: localtime_r fills the tm it is given from a valid time_t.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return String::new();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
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

fn csv_cell(v: &Json, d: char) -> String {
    let s = match v {
        Json::Array(a) => a
            .iter()
            .map(|x| csv_cell(x, d))
            .collect::<Vec<_>>()
            .join(";"),
        other => json_str(other),
    };
    csv_text(s, d)
}

/// RFC 4180: in quotes when it holds the delimiter, a quote or a newline,
/// the quotes in it doubled.
fn csv_text(s: String, d: char) -> String {
    if s.contains(d) || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Fields that lead human layouts, in this order.
const LEADING: [&str; 2] = ["address", "name"];

/// Bytes as a person reads them: `1.5 GB`, `72 MB`, `206 KB`.
#[must_use]
#[allow(clippy::cast_precision_loss)] // a size shown to one decimal
pub fn size_text(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e9 {
        format!("{:.1} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.0} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.0} KB", b / 1e3)
    } else {
        format!("{bytes} B")
    }
}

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
fn render_table(rows: &[Json], asked: &[String]) -> String {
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

fn render_delimited(rows: &[Json], asked: &[String], d: char) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let keys = if asked.is_empty() {
        union_keys(rows)
    } else {
        asked.to_vec() // one that no row has too: a script counts on its place
    };
    if keys.is_empty() {
        return String::new();
    }
    let sep = d.to_string();
    let head: Vec<String> = keys.iter().map(|k| csv_text(k.clone(), d)).collect();
    let mut out = head.join(&sep);
    out.push('\n');
    let cell = |out: &mut String, v: Option<&Json>| match v {
        None => {}
        // plain text and numbers as they are (most cells)
        Some(Json::String(s)) if !s.contains([d, '"', '\n', '\r']) => out.push_str(s),
        Some(Json::Number(n)) => push_number(out, n),
        Some(v) => out.push_str(&csv_cell(v, d)),
    };
    for r in rows {
        if let Json::Object(map) = r {
            // a row with every column, in order (most): no lookups
            if same_keys(keys.iter(), map) {
                for (i, v) in map.values().enumerate() {
                    if i > 0 {
                        out.push(d);
                    }
                    cell(&mut out, Some(v));
                }
            } else {
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(d);
                    }
                    cell(&mut out, map.get(k));
                }
            }
            out.push('\n');
        }
    }
    out
}

/// A field's value in a compact line; `key`: the field's name, where the
/// line doesn't say it.
fn field(out: &mut String, key: Option<&str>, v: &Json) {
    let from = out.len();
    display_into(out, v);
    let two = |p: &str| p.trim_start_matches(' ').starts_with('(') || is_keyed(p);
    // after a name comes what has no key
    let more = |mut parts: std::iter::Skip<std::str::Split<&str>>| match key {
        Some("name") => parts.next().is_some(),
        _ => parts.any(two),
    };
    if more(out[from..].split("  ").skip(1)) {
        let text = out.split_off(from);
        let quoted = if v.is_string() {
            v.clone()
        } else {
            Json::String(text)
        };
        out.push_str(&quoted.to_string());
    }
}

/// `part` starts as a field with its key does: `size=9`.
fn is_keyed(part: &str) -> bool {
    let part = part.trim_start_matches(' ');
    let key = part.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    key.len() < part.len() && key.starts_with('=')
}

/// One line per row. Primary fields (address, name, size, value) first, in
/// that order; remaining fields as `k=v`, blank ones skipped. Rows with no
/// primary fields fall back to pure `k=v` (no key is printed twice).
/// `as_is`: all in the rows' own order, which `--fields` gave them.
/// A text that would read as more than its own field's (`f  size=9`, the
/// binary's to choose) is quoted.
fn render_compact(rows: &[Json], as_is: bool) -> String {
    const PRIMARY: [&str; 4] = ["address", "name", "size", "value"];
    if rows.is_empty() {
        return "no results\n".into();
    }
    let mut out = String::new();
    for r in rows {
        let Json::Object(map) = r else {
            display_into(&mut out, r);
            out.push('\n');
            continue;
        };
        let mut first = true;
        let mut part = |out: &mut String| {
            if !std::mem::take(&mut first) {
                out.push_str("  ");
            }
        };
        // bare: what a row is (its address, its name) and what it holds; a
        // row that is neither (an xref's) has all keyed
        let lead = map.contains_key("address") || map.contains_key("name");
        let bare = |out: &mut String, k: &str, v: &Json| match (k, v) {
            ("size", Json::Number(n)) => {
                out.push('(');
                push_number(out, n);
                out.push(')');
            }
            _ => field(out, Some(k), v),
        };
        if lead && !as_is {
            for k in PRIMARY {
                if let Some(v) = map.get(k) {
                    part(&mut out);
                    bare(&mut out, k, v);
                }
            }
        }
        for (k, v) in map {
            if lead && PRIMARY.contains(&k.as_str()) {
                if as_is {
                    part(&mut out);
                    bare(&mut out, k, v);
                }
            } else if !is_blank(v) {
                part(&mut out);
                out.push_str(k);
                out.push('=');
                field(&mut out, None, v);
            }
        }
        out.push('\n');
    }
    out
}

/// Render decompiled C: each item's `code` without its blank edges, under
/// a `// name @ entry` line when it has them, one blank line between
/// items; `error` items render as a comment.
fn render_c(rows: &[Json]) -> String {
    let mut out = String::new();
    for r in rows {
        if !out.is_empty() {
            out.push('\n');
        }
        if let Json::Object(map) = r {
            let name = map.get("name").and_then(Json::as_str);
            if let Some(err) = map.get("error").and_then(|e| e.as_str()) {
                match name {
                    Some(n) => out.push_str(&format!("// {n}: error: {err}\n")),
                    None => out.push_str(&format!("// error: {err}\n")),
                }
                continue;
            }
            if let Some(code) = map.get("code").and_then(|c| c.as_str()) {
                if let (Some(name), Some(addr)) = (name, map.get("address").and_then(Json::as_str))
                {
                    out.push_str(&format!("// {name} @ {addr}{}\n", folded(map)));
                }
                out.push_str(code.trim_matches('\n'));
                out.push('\n');
            } else {
                out.push_str(&serde_json::to_string_pretty(r).unwrap_or_default());
                out.push('\n');
            }
        } else {
            out.push_str(&serde_json::to_string_pretty(r).unwrap_or_default());
            out.push('\n');
        }
    }
    crate::session::printable(&out) // a comment in the C may be the binary's text
}

/// What the fold rules took from a function's C, for its header line:
/// ` (folded: 3 rtk_thread, 1 rtk_lock; --raw shows every line)`.
fn folded(map: &serde_json::Map<String, Json>) -> String {
    let Some(Json::Object(f)) = map.get("folded") else {
        return String::new();
    };
    let each: Vec<String> = f.iter().map(|(k, n)| format!("{n} {k}")).collect();
    format!(" (folded: {}; --raw shows every line)", each.join(", "))
}

/// Render disassembly: a `label:` line where a symbol starts, then
/// `address  bytes  mnemonic operands  ; what the operands don't show`;
/// `>` marks the address `dis -C` was asked about.
fn render_asm(rows: &[Json]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    // As wide as the longest encoding here (x86: up to 30 hex digits).
    let bw = rows
        .iter()
        .filter_map(|r| r.get("bytes").and_then(Json::as_str))
        .map(|b| b.chars().count())
        .max()
        .unwrap_or(0);
    let marks = rows.iter().any(|r| r.get("at").is_some());
    for r in rows {
        if let Some(n) = r.get("undefined").and_then(Json::as_u64) {
            // bytes IDA left undefined, which the listing passes over
            let mark = if marks { "  " } else { "" };
            let at = r.get("address").and_then(Json::as_str).unwrap_or("");
            let _ = writeln!(
                out,
                "{mark}{at}  {:<bw$}  ; {n:#x} bytes undefined (no instruction, no data)",
                ""
            );
            continue;
        }
        let Some(mnemonic) = r.get("mnemonic").and_then(Json::as_str) else {
            out.push_str(&serde_json::to_string_pretty(r).unwrap_or_default());
            out.push('\n');
            continue;
        };
        let field = |k: &str| r.get(k).and_then(Json::as_str).unwrap_or("");
        if let Some(label) = r.get("label").and_then(Json::as_str) {
            let _ = writeln!(out, "{}:", escape_controls(label.to_string()));
        }
        let ops = r
            .get("operands")
            .and_then(Json::as_array)
            .map_or_default(|ops| ops.iter().map(display).collect::<Vec<_>>().join(", "));
        let mut notes: Vec<String> =
            r.get("refs")
                .and_then(Json::as_array)
                .map_or_default(|refs| {
                    refs.iter()
                        .filter_map(|x| x.get("name").and_then(Json::as_str))
                        // Names the operands already show add nothing.
                        .filter(|n| !ops.contains(n))
                        .map(str::to_string)
                        .collect()
                });
        if let Some(c) = r.get("comment").and_then(Json::as_str) {
            notes.push(c.to_string());
        }
        let tail = if notes.is_empty() {
            String::new()
        } else {
            // a long name or comment, clipped: the text is for reading (-o json has it whole)
            let t = escape_controls(notes.join(", "));
            if t.chars().count() > 120 {
                format!("  ; {}…", t.chars().take(119).collect::<String>())
            } else {
                format!("  ; {t}")
            }
        };
        let mark = if !marks {
            ""
        } else if r.get("at").is_some() {
            "> "
        } else {
            "  "
        };
        let mnemonic = format!("{} {mnemonic}", field("prefix"));
        let body = format!("{:<7} {ops}", mnemonic.trim_start());
        let _ = writeln!(
            out,
            "{mark}{}  {:<bw$}  {}{tail}",
            field("address"),
            field("bytes"),
            body.trim_end()
        );
    }
    out
}

/// Classic hexdump of a `memory_read` reply (`address`, `hex`): 16 bytes
/// per line, `address  hex bytes  |ascii|`.
#[must_use]
pub fn render_hexdump(d: &Json) -> String {
    use std::fmt::Write;
    let hex = d.get("hex").and_then(Json::as_str).unwrap_or("");
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
        .collect();
    let addr = d.get("address").and_then(Json::as_str).unwrap_or("0");
    let width = addr.len().max(8);
    let base = u64::from_str_radix(addr, 16).unwrap_or(0);
    let mut out = String::new();
    for (i, line) in bytes.chunks(16).enumerate() {
        let mut hexcol = String::with_capacity(49);
        for (j, b) in line.iter().enumerate() {
            let _ = write!(hexcol, "{b:02x} ");
            if j == 7 {
                hexcol.push(' ');
            }
        }
        let ascii: String = line
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let _ = writeln!(
            out,
            "{:0width$x}  {hexcol:<49} |{ascii}|",
            base.wrapping_add(16 * i as u64)
        );
    }
    out
}

/// `addr` on a terminal: per address a header (`address  loc`) and the
/// facts that apply, one per line.
#[must_use]
pub fn render_addr(rows: &[Json]) -> String {
    use std::fmt::Write;
    let s = |r: &Json, k: &str| r.get(k).and_then(Json::as_str).map(str::to_string);
    let n = |r: &Json, k: &str| r.get(k).and_then(Json::as_u64);
    let mut out = String::new();
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if let Some(err) = s(r, "error") {
            let hint = s(r, "hint").map_or_else(String::new, |h| format!(" ({h})"));
            let _ = writeln!(
                out,
                "{}: error: {err}{hint}",
                s(r, "input").unwrap_or_default()
            );
            continue;
        }
        let addr = s(r, "address").unwrap_or_default();
        let loc = match (s(r, "loc"), s(r, "segment")) {
            (None, None) => "(not in memory)".into(),
            (loc, _) => loc.unwrap_or_default(),
        };
        let _ = writeln!(out, "{addr}  {}", escape_controls(loc.clone()));
        let mut line = |k: &str, v: String| {
            let _ = writeln!(out, "  {k:<9}{}", escape_controls(v));
        };
        if let Some(b) = s(r, "segment") {
            let mut v = format!("{b}+{}", s(r, "segment_offset").unwrap_or_default());
            if let Some(p) = s(r, "perms") {
                v.push_str(&format!("  {p}"));
            }
            if let Some(fo) = s(r, "file_offset") {
                v.push_str(&format!("  file {fo}"));
            }
            line("segment", v);
        }
        if let Some(f) = s(r, "function") {
            line(
                "function",
                match s(r, "function_offset").as_deref() {
                    None | Some("0x0") => f,
                    Some(off) => format!("{f}+{off}"),
                },
            );
        }
        if let Some(c) = s(r, "code") {
            line(
                "code",
                match s(r, "code_address") {
                    Some(at) => format!("{c}  (instruction at {at})"),
                    None => c,
                },
            );
        }
        if let Some(ty) = s(r, "data") {
            let mut v = ty;
            if let Some(p) = s(r, "data_path") {
                v.push_str(&format!(" {p}"));
            }
            v.push_str(&format!(" @ {}", s(r, "data_address").unwrap_or_default()));
            if let Some(val) = s(r, "value") {
                v.push_str(&format!(" = {val}"));
            }
            if let Some(t) = s(r, "target") {
                v.push_str(&format!(" -> {t}"));
            }
            if let Some(b) = s(r, "bytes") {
                v.push_str(&format!("  [{b}]"));
            }
            line("data", v);
        } else if let Some(p) = s(r, "points_to") {
            line(
                "points",
                format!("{p} -> {}", s(r, "target").unwrap_or_default()),
            );
        }
        if let Some(sym) = s(r, "symbol")
            && sym != loc
        {
            line("symbol", sym);
        }
        if let Some(labels) = r.get("labels").and_then(Json::as_array) {
            let all: Vec<String> = labels.iter().map(display).collect();
            line("labels", all.join(", "));
        }
        if let Some(refs) = n(r, "refs_to")
            && refs > 0
        {
            line("refs_to", refs.to_string());
        }
    }
    out
}

/// `cg` rows as a tree: each function under the one it calls (callers) or
/// is called by (callees), `parent` naming it past depth 1; a function
/// appears once (the first call site the search met).
fn render_tree(rows: &[Json]) -> Result<String> {
    use std::fmt::Write;
    if rows.is_empty() {
        return Ok("no results\n".into());
    }
    if !rows.iter().all(|r| r.get("depth").is_some()) {
        return Err(Error::Format(
            "-o tree takes call graph rows (cg callers, cg callees)".into(),
        ));
    }
    let s = |r: &Json, k: &str| r.get(k).and_then(Json::as_str).unwrap_or("").to_string();
    let mut children: BTreeMap<String, Vec<&Json>> = BTreeMap::new();
    let mut roots = Vec::new();
    // one whose parent a filter left out is a root
    let there: std::collections::HashSet<String> = rows.iter().map(|r| s(r, "address")).collect();
    for r in rows {
        match r
            .get("parent")
            .and_then(Json::as_str)
            .filter(|p| there.contains(*p))
        {
            Some(p) => children.entry(p.to_string()).or_default().push(r),
            None => roots.push(r),
        }
    }
    let mut out = String::new();
    let mut stack: Vec<(&Json, usize)> = roots.iter().rev().map(|r| (*r, 0)).collect();
    while let Some((r, indent)) = stack.pop() {
        // how it calls: virtually, or an Objective-C send (`send stub`)
        let virt = match (r.get("virtual"), r.get("send").and_then(Json::as_str)) {
            (Some(_), _) => "  virtual".to_string(),
            (None, Some(f)) => format!("  send {f}"),
            (None, None) => String::new(),
        };
        let _ = writeln!(
            out,
            "{}{} ({})  at {}{virt}",
            "  ".repeat(indent),
            escape_controls(s(r, "name")),
            s(r, "address"),
            s(r, "call_site")
        );
        for c in children.get(&s(r, "address")).into_iter().flatten().rev() {
            stack.push((c, indent + 1));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::assert_matches;

    #[test]
    fn a_tree_keeps_a_row_whose_parent_a_filter_left_out() {
        let rows = [
            json!({"depth": 2, "name": "b", "address": "00002000", "call_site": "00002004", "parent": "00001000"}),
            json!({"depth": 3, "name": "c", "address": "00003000", "call_site": "00003004", "parent": "00002000"}),
        ];
        assert_eq!(
            render_tree(&rows).unwrap(),
            "b (00002000)  at 00002004\n  c (00003000)  at 00003004\n"
        );
    }

    #[test]
    fn control_characters_found_at_any_offset() {
        for c in [
            '\0', '\n', '\x1b', '\x7f', '\u{80}', '\u{85}', '\u{9f}', '\u{202e}', '\u{2066}',
        ] {
            for at in [0, 5, 15, 16, 17, 40] {
                let s: String = "x".repeat(at) + &c.to_string() + "tail";
                assert!(has_control(&s), "{c:?} at {at}");
            }
        }
        for s in [
            "",
            "plain ascii text, quite a bit longer than 16 bytes",
            "\u{a9} \u{e9}t\u{e9} \u{100}",
            "\u{1f600} \u{2026}",
        ] {
            assert!(!has_control(s), "{s:?}");
        }
    }

    #[test]
    fn sizes_as_people_read_them() {
        assert_eq!(size_text(512), "512 B");
        assert_eq!(size_text(206_735), "207 KB");
        assert_eq!(size_text(72_000_000), "72 MB");
        assert_eq!(size_text(1_509_000_000), "1.5 GB");
    }

    fn fixture() -> Vec<Json> {
        vec![
            json!({"name": "main", "address": "00401000", "size": 78, "tags": ["entry", "auth"]}),
            json!({"address": "00401010", "bytes": "55", "mnemonic": "PUSH", "operands": ["RBP"]}),
            json!({"name": "helper", "address": "00401050", "call_site": "00401060", "depth": 1}),
        ]
    }

    #[test]
    fn csv_quotes_delimiter_quote_newline() {
        // Columns stay aligned: comma cell quoted, quote doubled, embedded
        // newline kept inside quotes, plain cell unquoted.
        let rows = vec![json!({"name": "a,b", "comment": "say \"hi\"\nsecond", "plain": "ok"})];
        let out = render(&rows, Format::Csv).unwrap();
        // Keys keep the rows' order (serde_json preserve_order).
        assert_eq!(
            out,
            "name,comment,plain\n\"a,b\",\"say \"\"hi\"\"\nsecond\",ok\n"
        );
        // TSV: tabs also force quoting.
        let rows = vec![json!({"a": "x\ty", "b": "plain"})];
        let out = render(&rows, Format::Tsv).unwrap();
        let line = out.lines().nth(1).unwrap();
        assert_eq!(line, "\"x\ty\"\tplain");
        // a script's own column names too
        let out = render(&[json!({"a,b": 1, "c\"d": 2})], Format::Csv).unwrap();
        assert_eq!(out, "\"a,b\",\"c\"\"d\"\n1,2\n");
        // a list: its items joined by `;`
        let out = render(&[json!({"tags": ["entry", "auth"]})], Format::Csv).unwrap();
        assert_eq!(out, "tags\nentry;auth\n");
    }

    #[test]
    fn formats_by_name_and_the_machine_ones() {
        for name in Format::all().iter().chain(&["ndjson"]) {
            assert!(Format::parse(name).is_ok(), "{name}");
        }
        assert!(Format::parse("bogus").is_err());
        let rows = fixture();
        let lines: String = rows.iter().map(|r| format!("{r}\n")).collect();
        assert_eq!(render(&rows, Format::Jsonl).unwrap(), lines);
        // ids: the address before the name
        assert_eq!(render(&rows[..1], Format::Ids).unwrap(), "00401000\n");
        // a list field, one id a line: what `fn create -` reads
        let inside = vec![json!({"inside": ["0015db50", "0015e048"]})];
        assert_eq!(
            render(&inside, Format::Ids).unwrap(),
            "0015db50\n0015e048\n"
        );
        for f in [Format::Table, Format::Tree] {
            assert_eq!(render(&[], f).unwrap(), "no results\n");
        }
    }

    #[test]
    fn asked_fields_keep_their_order() {
        // as `--fields` leaves the rows: one lacks the first field
        let rows = vec![
            json!({"name": "f", "address": "10"}),
            json!({"thunk": true, "name": "g", "address": "20"}),
        ];
        let asked = ["thunk", "name", "address", "nowhere"].map(String::from);
        let out = |f| render_fields(&rows, &asked, f).unwrap();
        assert_eq!(
            out(Format::Csv),
            "thunk,name,address,nowhere\n,f,10,\ntrue,g,20,\n"
        );
        assert_eq!(
            out(Format::Table),
            "thunk  name  address\n       f     10\ntrue   g     20\n"
        );
        assert_eq!(out(Format::Compact), "f  10\nthunk=true  g  20\n");
        assert_eq!(
            render(&rows, Format::Compact).unwrap(),
            "10  f\n20  g  thunk=true\n"
        );
    }

    #[test]
    fn table_has_header_and_all_columns() {
        let out = render(&fixture(), Format::Table).unwrap();
        for col in "name address size tags bytes mnemonic operands call_site depth".split(' ') {
            assert!(out.contains(col), "missing column {col}:\n{out}");
        }
        let header: Vec<&str> = out.lines().next().unwrap().split_whitespace().collect();
        assert_eq!(header[..2], ["address", "name"], "{out}");
    }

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
    fn compact_puts_address_name_size_first_and_skips_blanks() {
        let rows = [
            json!({"address": "00401000", "name": "main", "tags": [], "refs": 2}),
            json!({"name": "main", "address": "00401000", "size": 78}),
        ];
        let out = render(&rows, Format::Compact).unwrap();
        assert_eq!(out, "00401000  main  refs=2\n00401000  main  (78)\n");
    }

    #[test]
    fn compact_quotes_a_text_that_reads_as_more_fields() {
        let row = |name: &str| {
            let r = json!({"address": "00401000", "name": name, "size": 7, "loc": name});
            render(&[r], Format::Compact).unwrap()
        };
        for plain in ["f", "a b", "x = 1", "f(int, char)", "a=b"] {
            assert_eq!(row(plain), format!("00401000  {plain}  (7)  loc={plain}\n"));
        }
        for forged in ["f  size=999  loc=main", "f  (999)", "f   thunk=true"] {
            assert_eq!(
                row(forged),
                format!("00401000  \"{forged}\"  (7)  loc=\"{forged}\"\n")
            );
        }
        // after a name comes what has no key; after others nothing without
        assert_eq!(
            row("f  00402000"),
            "00401000  \"f  00402000\"  (7)  loc=f  00402000\n"
        );
        // a line break is escaped once, quoted or not
        assert!(row("a\nb").contains("  a\\nb  "));
        assert!(row("a\nb  q=1").contains("  \"a\\nb  q=1\"  "));
    }

    #[test]
    fn c_format_with_headers() {
        let rows = vec![
            json!({"name": "main", "address": "00401000", "code": "int main() {\n  return 0;\n}\n"}),
            json!({"error": "decompile failed"}),
        ];
        let out = render(&rows, Format::C).unwrap();
        assert!(out.starts_with("// main @ 00401000\nint main()"));
        assert!(out.contains("// error: decompile failed"));
    }

    #[test]
    fn asm_format_columns() {
        let rows = vec![json!({
            "address": "00401010", "bytes": "897dfc", "mnemonic": "MOV",
            "operands": ["dword ptr [RBP + -0x4]", "EDI"],
            "refs": [{"to": "00404010", "name": "g_counter"}]
        })];
        let out = render(&rows, Format::Asm).unwrap();
        assert!(out.contains("MOV     dword ptr [RBP + -0x4], EDI"), "{out}");
        assert!(out.contains("; g_counter"), "{out}");
        let rows = vec![
            json!({"address": "00401010", "bytes": "f3a4", "prefix": "rep", "mnemonic": "movsb", "operands": []}),
        ];
        let out = render(&rows, Format::Asm).unwrap();
        assert_eq!(out, "00401010  f3a4  rep movsb\n");
    }

    #[test]
    fn asm_labels_comments_and_marks() {
        let rows = vec![
            json!({"address": "00401000", "label": "main", "bytes": "55", "mnemonic": "push", "operands": ["rbp"]}),
            json!({"address": "00401001", "bytes": "c3", "mnemonic": "retn", "operands": [], "comment": "done", "at": true}),
        ];
        let out = render(&rows, Format::Asm).unwrap();
        assert_eq!(
            out, "main:\n  00401000  55  push    rbp\n> 00401001  c3  retn  ; done\n",
            "{out}"
        );
        // a long comment, clipped in the text
        let long = vec![
            json!({"address": "00401000", "bytes": "c3", "mnemonic": "retn", "operands": [], "comment": "x".repeat(300)}),
        ];
        let line = render(&long, Format::Asm).unwrap();
        let tail = line.split("; ").nth(1).unwrap().trim_end();
        assert!(tail.chars().count() == 120 && tail.ends_with('…'), "{line}");
    }

    #[test]
    fn human_formats_escape_terminal_controls() {
        let rows = vec![json!({"address": "00401000", "value": "a\u{1b}[31mred\nx\u{9b}\u{202e}"})];
        for fmt in [Format::Table, Format::Compact] {
            let out = render(&rows, fmt).unwrap();
            assert!(
                !out.contains('\u{1b}') && !out.contains('\u{9b}'),
                "{fmt:?}: {out:?}"
            );
            assert!(
                out.contains("\\x1b[31mred\\nx\\x9b\\u202e"),
                "{fmt:?}: {out:?}"
            );
        }
        let c = json!({"name": "f", "address": "00401000", "code": "f(); // \u{1b}[31mred\n"});
        let c = render(&[c], Format::C).unwrap();
        assert_eq!(c, "// f @ 00401000\nf(); // \\x1b[31mred\n");
        // Machine formats keep the exact bytes.
        assert!(render(&rows, Format::Jsonl).unwrap().contains("\\u001b"));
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

    #[test]
    fn tree_nests_by_parent() {
        let rows = vec![
            json!({"name": "a", "address": "00000010", "call_site": "00000001", "depth": 1}),
            json!({"name": "b", "address": "00000020", "call_site": "00000002", "depth": 1, "virtual": true}),
            json!({"name": "c", "address": "00000030", "call_site": "00000011", "depth": 2, "parent": "00000010"}),
            json!({"name": "-[D e]", "address": "00000040", "call_site": "00000003", "depth": 1, "send": "super"}),
        ];
        assert_eq!(
            render(&rows, Format::Tree).unwrap(),
            "a (00000010)  at 00000001\n  c (00000030)  at 00000011\nb (00000020)  at 00000002  virtual\n\
             -[D e] (00000040)  at 00000003  send super\n"
        );
        let only_fn = vec![json!({"name": "main", "address": "00401000"})];
        assert_matches!(render(&only_fn, Format::Tree), Err(Error::Format(_)));
    }

    #[test]
    fn formats_have_names() {
        for (name, format) in [
            ("TABLE", Format::Table),
            ("NDJson", Format::Jsonl),
            ("code", Format::C),
            ("Assembly", Format::Asm),
        ] {
            assert_eq!(Format::parse(name).unwrap(), format, "{name}");
        }
        assert_eq!(
            Format::all().join(" "),
            "table compact json jsonl csv tsv ids tree c asm"
        );
        let e = Format::parse("Count").unwrap_err();
        assert_eq!(e.to_string(), "--count prints how many rows there are");
        assert_matches!(Format::parse("XML"), Err(Error::Format(f)) if f == "XML");
        let auto = [true, false].map(Format::auto);
        assert_eq!(auto, [Format::Table, Format::Compact]);
        assert!(auto.iter().all(|f| f.is_human()) && !Format::Asm.is_human());
    }

    #[test]
    fn an_id_a_line() {
        let rows = [
            json!({"size": 1, "id": 7, "name": "n"}),
            json!({"size": 1, "id": 7}),
            json!({"refs": [{"loc": "f+4", "address": "00401000"}, "x\ny", ["z"]], "size": 1}),
            json!({"inside": []}),
            json!({}),
            json!("a\tb"),
            json!([1, "b"]),
        ];
        assert_eq!(
            render(&rows, Format::Ids).unwrap(),
            "n\n7\n00401000\nx\\ny\nz\na\tb\n[1, b]\n"
        );
    }

    #[test]
    fn values_as_plain_text() {
        for (v, text, blank) in [
            (json!(null), "null", true),
            (json!(""), "", true),
            (json!([]), "[]", true),
            (json!({}), "{}", true),
            (json!(false), "false", false),
            (json!(0), "0", false),
            (json!("a \"b\""), "a \"b\"", false),
            (json!([1, "a", ["b", null]]), "[1, a, [b, null]]", false),
            (json!({"a": ["b"]}), r#"{"a":["b"]}"#, false),
        ] {
            assert_eq!((json_str(&v).as_str(), is_blank(&v)), (text, blank));
        }
        let rows = [json!({"a": [1]})];
        assert_eq!(
            render(&rows, Format::Json).unwrap(),
            "[\n  {\n    \"a\": [\n      1\n    ]\n  }\n]\n"
        );
    }
}
