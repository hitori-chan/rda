//! A value as text: numbers, sizes and times as people read them, and what a
//! terminal obeys made visible.

use std::fmt::Write as _;

use rda_common::filter::is_blank;
use serde_json::Value as Json;

use crate::say::{obeyed, push_obeyed};

/// A value as plain text, for a cell; a list reads `[a, b]`.
pub(super) fn json_str(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        Json::Array(items) => {
            let items: Vec<String> = items.iter().map(json_str).collect();
            format!("[{}]", items.join(", "))
        }
        other => other.to_string(),
    }
}

/// A JSON number as serde_json prints it; integers without `fmt`.
pub(super) fn push_number(out: &mut String, n: &serde_json::Number) {
    if let Some(u) = n.as_u64() {
        out.push_str(u.format_into(&mut core::fmt::NumBuffer::new()));
    } else if let Some(i) = n.as_i64() {
        out.push_str(i.format_into(&mut core::fmt::NumBuffer::new()));
    } else {
        let _ = write!(out, "{n}");
    }
}

/// `n` spaces appended to `out`.
pub(super) fn push_spaces(out: &mut String, mut n: usize) {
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
pub(super) fn escape_controls(s: String) -> String {
    if !has_control(&s) {
        return s;
    }
    let mut out = String::with_capacity(s.len() + 8);
    push_escaped(&mut out, &s);
    out
}

/// `s` holds a character a terminal obeys (`say::obeyed`). Every cell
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
pub(super) fn display(v: &Json) -> String {
    let mut s = String::new();
    display_into(&mut s, v);
    s
}

/// `display`, appended to `out`.
pub(super) fn display_into(out: &mut String, v: &Json) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{Format, render};
    use serde_json::json;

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
