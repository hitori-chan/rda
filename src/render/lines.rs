//! A row a line: CSV, TSV, and the compact form a pipe gets.

use rda_common::filter::is_blank;
use serde_json::Value as Json;

use super::text::{display_into, json_str, push_number};
use super::{same_keys, union_keys};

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

pub(super) fn render_delimited(rows: &[Json], asked: &[String], d: char) -> String {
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
pub(super) fn render_compact(rows: &[Json], as_is: bool) -> String {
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
