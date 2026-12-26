//! Output formats: rows as a table, compact lines, JSON, CSV, ids, a tree, C
//! or assembly.

mod code;
mod lines;
mod table;
mod text;

use serde_json::Value as Json;

use crate::error::{Error, Result};

use code::{render_asm, render_c, render_tree};
use lines::{render_compact, render_delimited};
use table::render_table;
use text::{display_into, json_str};

pub use code::{render_addr, render_hexdump};
pub use table::render_object;
pub use text::{local_time, size_text};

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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::assert_matches;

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
}
