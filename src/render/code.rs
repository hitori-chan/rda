//! C, assembly, bytes, what an address is, and rows as a tree.

use std::collections::BTreeMap;

use serde_json::Value as Json;

use super::text::{display, escape_controls};
use crate::error::{Error, Result};

/// Render decompiled C: each item's `code` without its blank edges, under
/// a `// name @ entry` line when it has them, one blank line between
/// items; `error` items render as a comment.
pub(super) fn render_c(rows: &[Json]) -> String {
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
    crate::say::printable(&out) // a comment in the C may be the binary's text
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
pub(super) fn render_asm(rows: &[Json]) -> String {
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
pub(super) fn render_tree(rows: &[Json]) -> Result<String> {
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
    use crate::render::{Format, render};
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
}
