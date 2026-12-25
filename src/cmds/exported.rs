//! What an export file sets, line by line, to tell what writing a new
//! export over it would drop: a setting is its command and what it is on
//! (a name's address, a comment's address and kind, a variable's function
//! and place), not its value, so a changed one is the same setting.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value as Json;

use super::tools::split;

/// What `export` counts that is no work of the database's: other images'
/// symbols, which `sym copy` gives again.
const NO_WORK: &str = "import names";

/// What an export holds, as `3 comments, 1 patch`; None: nothing.
#[must_use]
pub fn counted(counts: &Json) -> Option<String> {
    let what: Vec<String> = counts
        .as_object()?
        .iter()
        .map(|(kind, n)| match n.as_u64() {
            Some(1) => format!("1 {}", one(kind)),
            _ => format!("{n} {kind}"),
        })
        .collect();
    (!what.is_empty()).then(|| what.join(", "))
}

/// The work a database holds: what deleting it would lose.
#[derive(Debug, PartialEq, Eq)]
pub struct Work {
    /// As `counted`: `3 names, 1 comment`.
    pub what: String,
    /// An export has some of it.
    told: bool,
    /// No line of an export has some of it.
    untold: bool,
    /// An export's first lines of it, and how many more there are.
    first: Vec<String>,
    more: usize,
}

/// The lines of an export a refusal shows: enough to see whose work it is.
const SHOWN: usize = 4;

impl Work {
    /// The first lines an export has of it, each after `sep`.
    #[must_use]
    pub fn shown(&self, sep: &str) -> String {
        let more = match self.more {
            0 => None,
            n => Some(format!("… {n} more")),
        };
        self.first
            .iter()
            .chain(&more)
            .map(|l| format!("{sep}{l}"))
            .collect()
    }

    /// What keeps it, of the database `name`.
    #[must_use]
    pub fn kept_by(&self, name: &str) -> String {
        let export = format!(
            "`rda -d {} export --out FILE` keeps",
            crate::session::shell_word(name)
        );
        match (self.told, self.untold) {
            (_, false) => format!("{export} it"),
            (true, true) => format!("{export} what a command can make again, not the rest"),
            (false, true) => "`rda export` has no line for it".into(),
        }
    }
}

/// The work in a database, of `export`'s reply on it: what no line can
/// tell (`unread`, `untold`) too.
#[must_use]
pub fn work(value: &Json) -> Option<Work> {
    let reply = &value["data"];
    let mut counts = reply["counts"].clone();
    counts.as_object_mut()?.remove(NO_WORK);
    let told = counted(&counts).is_some();
    let unread = reply["unread"].as_u64().is_some_and(|n| n > 0);
    if let Some(n) = reply["unread"].as_u64().filter(|n| *n > 0) {
        counts["variables"] = (n + counts["variables"].as_u64().unwrap_or(0)).into();
    }
    let untold = reply["untold"].as_array().into_iter().flatten();
    let untold: Vec<String> = untold
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect();
    let rest = unread || !untold.is_empty();
    let what: Vec<String> = counted(&counts).into_iter().chain(untold).collect();
    // after the head's comments, up to the other images' symbols
    let lines: Vec<&str> = value["text"]
        .as_str()
        .unwrap_or_default()
        .lines()
        .skip_while(|l| l.starts_with('#'))
        .take_while(|l| !l.starts_with('#'))
        .collect();
    (!what.is_empty()).then(|| Work {
        what: what.join(", "),
        told,
        untold: rest,
        first: lines.iter().take(SHOWN).map(|l| cut(l, 100)).collect(),
        more: lines.len().saturating_sub(SHOWN),
    })
}

/// `line`, at most `n` characters of it.
fn cut(line: &str, n: usize) -> String {
    match line.char_indices().nth(n) {
        Some((i, _)) => format!("{}…", &line[..i]),
        None => line.to_string(),
    }
}

/// One of what `export` counts (`names`, `patches`): `name`, `patch`.
fn one(kind: &str) -> &str {
    kind.strip_suffix("es")
        .filter(|s| s.ends_with("ch"))
        .or_else(|| kind.strip_suffix('s'))
        .unwrap_or(kind)
}

/// The settings of `old` that `new` lacks, counted by command (`cmt set`),
/// and the lines holding them.
#[must_use]
pub fn lost<'a>(old: &'a str, new: &str) -> (BTreeMap<String, usize>, Vec<&'a str>) {
    let have = settings(new);
    let mut by = BTreeMap::new();
    let mut lines = Vec::new();
    for (key, cmd, line) in parse(old) {
        if !have.contains(&key) {
            *by.entry(cmd).or_insert(0) += 1;
            lines.push(line);
        }
    }
    (by, lines)
}

/// The binary an export is of (`# rda export of NAME (sha256 HEX)`): its
/// name and hash.
#[must_use]
pub fn of(text: &str) -> Option<(String, String)> {
    let head = text.lines().next()?.strip_prefix("# rda export of ")?;
    let (name, rest) = head.rsplit_once(" (sha256 ")?;
    Some((name.to_string(), rest.strip_suffix(')')?.to_string()))
}

fn settings(text: &str) -> HashSet<String> {
    parse(text).into_iter().map(|(k, _, _)| k).collect()
}

/// (setting, command, line) of each line; a line `split` can't read is
/// its own setting.
fn parse(text: &str) -> Vec<(String, String, &str)> {
    let lines: Vec<(Vec<String>, &str)> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut words = split(l).unwrap_or_default();
            if let Some(i) = words.iter().position(|w| w == "--") {
                words.remove(i); // before a value that starts with `-`
            }
            (words, l)
        })
        .collect();
    // a variable's function by the name a rename in the same file gives it
    let fns: HashMap<&str, String> = lines
        .iter()
        .filter_map(|(w, _)| match w.as_slice() {
            [c, v, a, name] if c == "sym" && v == "rename" => Some((name.as_str(), addr(a))),
            _ => None,
        })
        .collect();
    let func = |f: &String| fns.get(f.as_str()).cloned().unwrap_or_else(|| addr(f));
    lines
        .iter()
        .map(|(w, line)| {
            let cmd = match w.as_slice() {
                [c, v, ..] => format!("{c} {v}"),
                _ => "line".into(),
            };
            let key = match w.as_slice() {
                [c, v, a, ..] if c == "sym" && (v == "rename" || v == "rm") => {
                    Some(format!("sym {}", addr(a)))
                }
                [c, v, a, ..] if c == "fn" && (v == "create" || v == "rm") => {
                    Some(format!("fn {}", addr(a)))
                }
                [c, v, a, ..] if c == "type" && v == "apply" => Some(format!("apply {}", addr(a))),
                [c, v, n] if c == "type" && v == "rm" => Some(format!("type {n}")),
                [c, v, decl] if c == "type" && v == "create" => {
                    type_name(decl).map(|n| format!("type {n}"))
                }
                [c, v, a, rest @ ..] if c == "cmt" && v == "set" => {
                    let kind = rest
                        .iter()
                        .position(|x| x == "--kind")
                        .and_then(|i| rest.get(i + 1))
                        .map_or("", String::as_str);
                    Some(format!("cmt {} {kind}", addr(a)))
                }
                [c, v, f, var, ..]
                    if c == "lvar" && (v == "retype" || v == "rename" || v == "cmt") =>
                {
                    Some(format!("lvar {v} {} {var}", func(f)))
                }
                [c, v, a, ..] if c == "tag" && v == "add" => Some(format!("tag {}", addr(a))),
                [c, v, a, ..] if c == "patch" && v == "bytes" => Some(format!("patch {}", addr(a))),
                _ => None,
            };
            (key.unwrap_or_else(|| format!("= {line}")), cmd, *line)
        })
        .collect()
}

/// An address as one key whichever way it is written (`0x401000`,
/// `00401000`); a name as it is.
fn addr(a: &str) -> String {
    let h = a.trim_prefix("0x");
    if !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()) {
        let t = h.trim_start_matches('0').to_ascii_lowercase();
        if t.is_empty() { "0".into() } else { t }
    } else {
        a.to_string()
    }
}

/// The name a declaration `type create` takes declares: `struct
/// __fixed(0x40) Foo { … }`, `struct PoolClass<A>;`, `typedef int BOOL;`,
/// `typedef void (__fastcall *cb)(int);`, its name in backquotes or not.
/// None: not one of those.
fn type_name(decl: &str) -> Option<String> {
    let mut s = String::with_capacity(decl.len());
    let mut rest = decl;
    while let Some(i) = rest.find("/*") {
        s.push_str(&rest[..i]);
        s.push(' ');
        rest = rest[i..].find("*/").map_or("", |j| &rest[i + j + 2..]);
    }
    s.push_str(rest);
    let s = s.trim();
    if let Some(t) = s.strip_prefix("typedef") {
        let t = t.split(';').next()?.trim_end();
        if let Some(open) = t.find('(')
            && let Some(close) = t[open..].find(')')
            && t[open..open + close].contains('*')
        {
            return last_ident(&t[open + 1..open + close]);
        }
        return last_ident(t.split('[').next().unwrap_or(t)); // `key[16]`
    }
    let mut t = s;
    let mut kw = false;
    loop {
        t = t.trim_start();
        let word: String = t
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if word.is_empty() {
            break;
        }
        let after = &t[word.len()..];
        if matches!(word.as_str(), "struct" | "union" | "enum" | "class") {
            kw = true;
            t = after;
        } else if word.starts_with("__") || word == "alignas" {
            // an attribute: `__cppobj`, `__fixed(0x40)`, `__attribute__((…))`
            t = skip_parens(after.trim_start());
        } else {
            break;
        }
    }
    if !kw {
        return None;
    }
    if let Some((name, _)) = quoted(t) {
        return Some(name);
    }
    let mut name = String::new();
    let mut depth = 0;
    for (i, c) in t.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            '{' | ';' if depth == 0 => break,
            ':' if depth == 0 && !t[i..].starts_with("::") && !name.ends_with(':') => break,
            c if c.is_whitespace() && depth == 0 => break,
            _ => {}
        }
        name.push(c);
    }
    (!name.is_empty()).then_some(name)
}

/// The name in backquotes that `t` starts with, and what is after it.
fn quoted(t: &str) -> Option<(String, &str)> {
    let mut chars = t.strip_prefix('`')?.chars();
    let mut name = String::new();
    loop {
        match chars.next()? {
            '`' => return Some((name, chars.as_str())),
            '\\' => name.push(chars.next()?),
            c => name.push(c),
        }
    }
}

fn skip_parens(t: &str) -> &str {
    if !t.starts_with('(') {
        return t;
    }
    let mut depth = 0;
    for (i, c) in t.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &t[i + 1..];
                }
            }
            _ => {}
        }
    }
    ""
}

fn last_ident(t: &str) -> Option<String> {
    let t = t.trim_end();
    if t.ends_with('`') {
        let mut starts = t.match_indices('`').map(|(i, _)| quoted(&t[i..]));
        let whole = starts.find(|q| q.as_ref().is_some_and(|(_, rest)| rest.is_empty()));
        return whole.flatten().map(|(name, _)| name);
    }
    let start = t
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | ':'))
        .last()
        .map(|(i, _)| i)?;
    Some(t[start..].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_counts_as_work() {
        use serde_json::json;
        let all = json!({"patches": 1, "data types": 2, "names": 1, "import names": 419});
        assert_eq!(
            counted(&all).as_deref(),
            Some("1 patch, 2 data types, 1 name, 419 import names")
        );
        let of = |counts: &Json, unread: u64| {
            work(&json!({"data": {"counts": counts, "unread": unread}})).map(|w| w.what)
        };
        assert_eq!(
            of(&all, 0).as_deref(),
            Some("1 patch, 2 data types, 1 name")
        );
        assert_eq!(of(&json!({"import names": 419}), 0), None);
        assert_eq!(of(&json!({}), 2).as_deref(), Some("2 variables"));
        assert_eq!(
            of(&json!({"variables": 1}), 2).as_deref(),
            Some("3 variables")
        );
        // what an export has no line for holds it too
        let r = json!({
            "data": {"counts": {"names": 1}, "unread": 0, "untold": ["patched bytes", "x"]},
            "text": "# rda export of a\nsym rename 1 a\n# other images' symbols\nsym rename 2 b\n",
        });
        let w = work(&r).unwrap();
        assert_eq!(w.what, "1 name, patched bytes, x");
        assert_eq!(w.shown("\n  "), "\n  sym rename 1 a");
        assert!(w.kept_by("a").ends_with("not the rest"));
        let w = work(&json!({"data": {"counts": {}, "unread": 0, "untold": ["x"]}})).unwrap();
        assert_eq!(w.kept_by("a"), "`rda export` has no line for it");
        let w = work(&json!({"data": {"counts": {"names": 1}, "unread": 0}})).unwrap();
        assert_eq!(w.kept_by("a"), "`rda -d a export --out FILE` keeps it");
        assert_eq!(counted(&json!({})), None);
        assert_eq!(
            counted(&json!({"comments": 2})).as_deref(),
            Some("2 comments")
        );
    }

    #[test]
    fn type_names() {
        for (decl, name) in [
            ("struct FenceEncoder;", "FenceEncoder"),
            (
                "struct __fixed(0x15E8) AGXFirmware { __at(0x0000) AGXFirmware_vtbl *__vftable /*VFT*/; };",
                "AGXFirmware",
            ),
            (
                "struct PoolClass<AGFIChannelCommand3D>;",
                "PoolClass<AGFIChannelCommand3D>",
            ),
            ("struct Box<int,char> { long a; }", "Box<int,char>"),
            ("struct __cppobj Drv : Fam { int x; };", "Drv"),
            ("struct /*VFT*/ Drv_vtbl { void *f; };", "Drv_vtbl"),
            ("struct ns::Inner { int a; };", "ns::Inner"),
            ("enum mode : __int32 { A = 0 };", "mode"),
            ("union u { int a; float b; };", "u"),
            ("typedef int BOOL;", "BOOL"),
            ("typedef struct pair pair_t;", "pair_t"),
            ("typedef unsigned char key[16];", "key"),
            (
                "typedef void (__fastcall *callback)(int, char *);",
                "callback",
            ),
            ("typedef int ns::len;", "ns::len"),
            ("struct __fixed(0x8) `a<b; c>` { int x; };", "a<b; c>"),
            ("typedef `ns::T` *`x \\` y`[4];", "x ` y"),
            ("typedef void (*`ns::cb`)(int);", "ns::cb"),
        ] {
            assert_eq!(type_name(decl).as_deref(), Some(name), "{decl}");
        }
        assert_eq!(type_name("int x;"), None);
    }

    #[test]
    fn what_an_export_drops() {
        let old = "# rda export of k (sha256 ab)\n\
            sym rename fffffe0008e6bdc8 Foo::bar\n\
            sym rename 401000 old_name\n\
            cmt set 0x401000 'old text' --kind line\n\
            cmt set 401000 'its function' --kind func\n\
            type create 'struct ring { int head; };'\n\
            type apply 401010 'int (int x)'\n\
            lvar retype old_name x0@401004 'ring *'\n\
            tag add 401000 decoded\n\
            fn noreturn 401020\n";
        // changed values, a renamed function's variable, another spelling
        // of an address: nothing lost
        let same = "sym rename fffffe0008e6bdc8 Foo::baz\n\
            sym rename 00401000 new_name\n\
            cmt set 401000 $'new\\ntext' --kind line\n\
            cmt set 401000 'its function' --kind func\n\
            type create 'struct ring { int head; int tail; };'\n\
            type apply 401010 'int (long x)'\n\
            lvar retype new_name x0@401004 'ring *'\n\
            tag add 401000 decoded math\n\
            fn noreturn 401020\n";
        assert!(lost(old, same).1.is_empty());
        // a database without them: each counted by its command
        let (by, lines) = lost(old, "sym rename 401000 new_name\n");
        assert_eq!(lines.len(), 8);
        assert_eq!(lines[0], "sym rename fffffe0008e6bdc8 Foo::bar");
        assert_eq!(
            by.iter()
                .map(|(k, v)| format!("{v} {k}"))
                .collect::<Vec<_>>(),
            [
                "2 cmt set",
                "1 fn noreturn",
                "1 lvar retype",
                "1 sym rename",
                "1 tag add",
                "1 type apply",
                "1 type create"
            ]
        );
        // text that starts with `-` is after a `--`: the same setting
        let dash = "cmt set 401000 --kind line -- '-- TODO'\n";
        assert!(lost("cmt set 401000 todo --kind line\n", dash).1.is_empty());
        assert!(lost(dash, "cmt set 401000 todo --kind func\n").1.len() == 1);
        assert_eq!(of(old), Some(("k".into(), "ab".into())));
        assert_eq!(of("cmt set 1 x\n"), None);
    }
}
