//! Settings: one key set ([`KEYS`]), layered. Highest wins: a flag, the
//! environment (`RDA_<KEY>`, `.` → `_`: `RDA_TIMEOUT_CALL`), the workspace's
//! `.rda.local.toml`, its `.rda.toml`, the global
//! `$XDG_CONFIG_HOME/rda/config.toml`, the default. What names a program
//! ([`Kind::Program`]) no workspace sets: its files come with the folder.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Path,
    /// Something rda runs, or has IDA load.
    Program,
    Text,
    Number,
}

pub struct Key {
    pub name: &'static str,
    pub kind: Kind,
    pub default: &'static str,
    pub doc: &'static str,
}

const fn key(name: &'static str, kind: Kind, default: &'static str, doc: &'static str) -> Key {
    Key {
        name,
        kind,
        default,
        doc,
    }
}

pub const KEYS: &[Key] = &[
    key(
        "nexus.cmd",
        Kind::Program,
        "ida-nexus",
        "the ida-nexus program",
    ),
    key(
        "worker.idle",
        Kind::Number,
        "1800",
        "an IDA process rda started exits after this many idle secs",
    ),
    key(
        "worker.max",
        Kind::Number,
        "0",
        "with this many IDA processes up, starting one closes the longest idle first (0: only when memory is short)",
    ),
    key(
        "timeout.call",
        Kind::Number,
        // a shell an agent runs commands in often gives them 120 s
        "100",
        "IDA's time for one command, secs",
    ),
    key(
        "timeout.open",
        Kind::Number,
        "1800",
        "analysis and recovery passes when opening, secs",
    ),
    key(
        "timeout.launch",
        Kind::Number,
        "120",
        "an IDA process that does nothing for this long as it starts is stopped, secs",
    ),
    key(
        "limit",
        Kind::Number,
        "100",
        "rows a list shows without --limit (0 = all); unset, only on a terminal",
    ),
    key(
        "format",
        Kind::Text,
        "auto",
        "output format (auto: table on a terminal, compact piped; jsonl for scripts)",
    ),
    key(
        "scripts_dir",
        Kind::Path,
        "",
        "a directory: `rda py -F NAME` runs NAME(.py) from it, and Python imports from it",
    ),
    key(
        "patch.llvm_mc",
        Kind::Program,
        "llvm-mc",
        "LLVM's assembler, for `patch asm` on AArch64 (llvm)",
    ),
];

fn names() -> String {
    let names: Vec<&str> = KEYS.iter().map(|k| k.name).collect();
    names.join(", ")
}

/// Why a workspace's file can't have `key`.
#[must_use]
pub fn not_here(key: &str) -> String {
    format!(
        "{key} names a program, which no workspace sets (a folder from elsewhere could bring its own): \
         `rda cfg set {key} PATH` is for every workspace"
    )
}

#[must_use]
pub fn find_key(name: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.name == name)
}

/// The global config file.
#[must_use]
pub fn global_file() -> PathBuf {
    crate::pkg::xdg("XDG_CONFIG_HOME", ".config").join("rda/config.toml")
}

/// Where a value came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Env(String),
    File(PathBuf),
    Default,
}

#[derive(Debug, Default)]
pub struct Config {
    global: toml::Table,
    /// The workspace's files and their tables, the one read on top last.
    pub local: Vec<(PathBuf, toml::Table)>,
}

fn lookup<'a>(t: &'a toml::Table, key: &str) -> Option<&'a toml::Value> {
    let mut cur = t;
    let parts: Vec<&str> = key.split('.').collect();
    for (i, p) in parts.iter().enumerate() {
        let v = cur.get(*p)?;
        if i + 1 == parts.len() {
            return Some(v);
        }
        cur = v.as_table()?;
    }
    None
}

fn value_text(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub fn read_table(p: &Path) -> Result<toml::Table> {
    match std::fs::read_to_string(p) {
        Ok(s) => s
            .parse::<toml::Table>()
            .map_err(|e| Error::Config(format!("{}: {e}", p.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(toml::Table::new()),
        Err(e) => Err(Error::Config(format!("{}: {e}", p.display()))),
    }
}

impl Config {
    /// Load the global file and the workspace's (`local`: `.rda.toml`,
    /// then `.rda.local.toml`, which wins). A key nothing reads is an error:
    /// a setting's name mistyped, an alias outside `[db]`.
    pub fn load(local: &[PathBuf]) -> Result<Config> {
        Config::read(&global_file(), local)
    }

    fn read(global: &Path, local: &[PathBuf]) -> Result<Config> {
        let read = |f: &Path, workspace: bool| -> Result<toml::Table> {
            let t = read_table(f)?;
            let bad = |what: String| Error::Config(format!("{}: {what}", f.display()));
            let mut unknown = Vec::new();
            unread(&t, "", &mut unknown);
            if let Some(first) = unknown.first() {
                // `cfg unset --local` writes the shared file alone, and no
                // command names a key in quotes
                let local = if workspace { " --local" } else { "" };
                let hint = if f.ends_with(crate::workspace::LOCAL) || first.contains('"') {
                    String::new()
                } else {
                    format!("; `rda cfg unset {first}{local}` takes it out")
                };
                return Err(bad(format!(
                    "unknown setting {} (settings: {}; aliases go under [db]){hint}",
                    unknown.join(", "),
                    names()
                )));
            }
            let program = KEYS
                .iter()
                .find(|k| workspace && k.kind == Kind::Program && lookup(&t, k.name).is_some());
            match program {
                Some(k) => Err(bad(not_here(k.name))),
                None => Ok(t),
            }
        };
        Ok(Config {
            global: read(global, false)?,
            local: local
                .iter()
                .map(|f| Ok((f.clone(), read(f, true)?)))
                .collect::<Result<_>>()?,
        })
    }

    /// The value of `key` and where it came from.
    #[must_use]
    pub fn get(&self, key: &str) -> (String, Source) {
        let env = format!("RDA_{}", key.to_ascii_uppercase().replace('.', "_"));
        if let Ok(v) = std::env::var(&env)
            && !v.is_empty()
        {
            return (v, Source::Env(env));
        }
        for (f, t) in self.local.iter().rev() {
            if let Some(v) = lookup(t, key) {
                return (
                    self.expand(key, &value_text(v), f.parent()),
                    Source::File(f.clone()),
                );
            }
        }
        if let Some(v) = lookup(&self.global, key) {
            return (
                self.expand(key, &value_text(v), global_file().parent()),
                Source::File(global_file()),
            );
        }
        (
            find_key(key).map_or("", |k| k.default).to_string(),
            Source::Default,
        )
    }

    fn expand(&self, key: &str, v: &str, base: Option<&Path>) -> String {
        if find_key(key).is_none_or(|k| !matches!(k.kind, Kind::Path | Kind::Program)) {
            return v.to_string();
        }
        if let Some(rest) = v.strip_prefix("~/") {
            return crate::pkg::home().join(rest).display().to_string();
        }
        match base {
            Some(b) if v.contains('/') && !v.starts_with('/') => b.join(v).display().to_string(),
            _ => v.to_string(),
        }
    }

    pub fn number(&self, key: &str) -> Result<u64> {
        let (v, src) = self.get(key);
        v.trim().parse().map_err(|_| {
            Error::Config(format!(
                "{key} = {v:?} ({}) is not a number",
                source_text(&src)
            ))
        })
    }

    #[must_use]
    pub fn text(&self, key: &str) -> String {
        self.get(key).0
    }
}

/// The keys of `t` (at `under`) that are no setting, nor what else a file
/// has: `[db]` (workspace.rs reads it) and `[[fold]]`.
fn unread(t: &toml::Table, under: &str, out: &mut Vec<String>) {
    for (k, v) in t {
        // `"nexus.cmd" = …` is one key with a dot in it, not a setting
        let key = if under.is_empty() && find_key(k).is_some_and(|_| k.contains('.')) {
            format!("{k:?} (write it without the quotes)")
        } else if k.contains('.') {
            format!("{k:?}")
        } else {
            k.clone()
        };
        let name = if under.is_empty() {
            key
        } else {
            format!("{under}.{key}")
        };
        if under.is_empty() && (k == "db" || k == "fold") || find_key(&name).is_some() {
            continue;
        }
        match v {
            toml::Value::Table(t) => unread(t, &name, out),
            _ => out.push(name),
        }
    }
}

/// A fold rule (`[[fold]]`, `rda help workspace`): lines of C an idiom
/// takes, shown as one by `dec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fold {
    pub name: String,
    /// C with placeholders (`$x`, `$_`, `...`).
    pub pattern: String,
    /// The line it becomes (empty: none).
    pub replace: String,
}

impl Config {
    /// The fold rules for the database `alias` names: the global file's,
    /// then the workspace's. A rule's `db` lists the aliases it is for
    /// (`*` and `?` as in a shell); without one it is for every database.
    pub fn folds(&self, alias: Option<&str>) -> Result<Vec<Fold>> {
        let mut out = Vec::new();
        let global = (global_file(), self.global.clone());
        for (file, t) in std::iter::once(&global).chain(&self.local) {
            let Some(v) = t.get("fold") else { continue };
            let bad = |what: String| Error::Config(format!("{}: {what}", file.display()));
            let rules = v
                .as_array()
                .ok_or_else(|| bad("fold rules are [[fold]] tables".into()))?;
            for (i, r) in rules.iter().enumerate() {
                let at = |k: &str| format!("[[fold]] {}: {k}", i + 1);
                let r = r
                    .as_table()
                    .ok_or_else(|| bad(format!("[[fold]] {} is not a table", i + 1)))?;
                if let Some(k) = r
                    .keys()
                    .find(|k| !["name", "match", "replace", "db"].contains(&k.as_str()))
                {
                    return Err(bad(format!(
                        "{}: unknown key (a rule has name, match, replace, db)",
                        at(k)
                    )));
                }
                let text = |k: &str| {
                    r.get(k)
                        .and_then(toml::Value::as_str)
                        .map(str::to_string)
                        .ok_or_else(|| bad(format!("{} must be a string", at(k))))
                };
                let dbs: Option<Vec<String>> = match r.get("db") {
                    None => None,
                    Some(toml::Value::String(d)) => Some(vec![d.clone()]),
                    Some(toml::Value::Array(a)) => Some(
                        a.iter()
                            .map(|d| d.as_str().map(str::to_string))
                            .collect::<Option<_>>()
                            .ok_or_else(|| bad(format!("{} lists aliases", at("db"))))?,
                    ),
                    Some(_) => return Err(bad(format!("{} lists aliases", at("db")))),
                };
                let rule = Fold {
                    name: text("name")?,
                    pattern: text("match")?,
                    replace: text("replace")?,
                };
                if dbs.is_none_or(|d| alias.is_some_and(|a| d.iter().any(|p| glob(p, a)))) {
                    out.push(rule);
                }
            }
        }
        Ok(out)
    }
}

/// `s` matches the shell pattern `p` (`*`, `?`).
fn glob(p: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (p.chars().collect(), s.chars().collect());
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while j < s.len() {
        if i < p.len() && (p[i] == '?' || p[i] == s[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(st) = star {
            i = st + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == '*')
}

#[must_use]
pub fn source_text(s: &Source) -> String {
    match s {
        Source::Env(v) => format!("env {v}"),
        Source::File(p) => p.display().to_string(),
        Source::Default => "default".into(),
    }
}

/// Set (`Some`) or remove (`None`) `key` in the file `path`; the rest of
/// the file as it was (comments, order, layout).
pub fn write_key(path: &Path, key: &str, value: &str) -> Result<()> {
    let k = find_key(key).ok_or_else(|| unknown_key(key))?;
    let _one = crate::pkg::lock(path);
    let mut doc = read_doc(path)?;
    let (last, parents) = key.rsplit_once('.').map_or((key, ""), |(a, b)| (b, a));
    let mut cur: &mut dyn toml_edit::TableLike = doc.as_table_mut();
    for p in parents.split('.').filter(|p| !p.is_empty()) {
        cur = cur
            .entry(p)
            .or_insert(toml_edit::table())
            .as_table_like_mut()
            .ok_or_else(|| Error::Config(format!("{}: {p} is not a table", path.display())))?;
    }
    if k.kind == Kind::Number {
        let n = value
            .parse::<i64>()
            .map_err(|_| Error::Usage(format!("{key} takes a number, not {value:?}")))?;
        set_value(cur, last, n);
    } else {
        set_value(cur, last, value);
    }
    write_doc(path, &doc)
}

/// Takes `key` out of the file at `path`: one no setting has too, which
/// stops every other command.
pub fn unset_key(path: &Path, key: &str) -> Result<()> {
    let _one = crate::pkg::lock(path);
    let mut stray = Vec::new();
    unread(&read_table(path)?, "", &mut stray);
    // no other: `db` is every alias
    if find_key(key).is_none() && !stray.iter().any(|k| k == key) {
        return Err(unknown_key(key));
    }
    let mut doc = read_doc(path)?;
    if remove(doc.as_table_mut(), key) {
        write_doc(path, &doc)?;
    }
    Ok(())
}

/// Removes `key` (`a.b`), and a table left empty: whether it was there.
fn remove(t: &mut dyn toml_edit::TableLike, key: &str) -> bool {
    let Some((first, rest)) = key.split_once('.') else {
        return t.remove(key).is_some();
    };
    let Some(under) = t.get_mut(first).and_then(|i| i.as_table_like_mut()) else {
        return false;
    };
    let had = remove(under, rest);
    if had && under.is_empty() {
        t.remove(first);
    }
    had
}

fn unknown_key(key: &str) -> Error {
    Error::Usage(format!("unknown setting {key:?} (settings: {})", names()))
}

/// The file `p` to edit (empty when there is none): what rda writes into
/// it leaves the rest as the user wrote it.
pub fn read_doc(p: &Path) -> Result<toml_edit::DocumentMut> {
    match std::fs::read_to_string(p) {
        Ok(s) => s
            .parse::<toml_edit::DocumentMut>()
            .map_err(|e| Error::Config(format!("{}: {e}", p.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(toml_edit::DocumentMut::new()),
        Err(e) => Err(Error::Config(format!("{}: {e}", p.display()))),
    }
}

pub fn write_doc(p: &Path, doc: &toml_edit::DocumentMut) -> Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| Error::Config(format!("{}: {e}", d.display())))?;
    }
    write_whole(p, &doc.to_string()).map_err(|e| Error::Config(format!("{}: {e}", p.display())))
}

/// Writes a file of the user's: a whole one or the old one, for a reader
/// meanwhile or a full disk. A link stays one (a .rda.toml kept elsewhere).
pub fn write_whole(p: &Path, text: &str) -> std::io::Result<()> {
    let had = std::fs::metadata(p);
    if had.as_ref().is_ok_and(|m| !m.is_file()) {
        return std::fs::write(p, text); // a pipe, /dev/stdout
    }
    let p = &std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let tmp = p.with_added_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, text)
        .and_then(|()| match had {
            Ok(m) => std::fs::set_permissions(&tmp, m.permissions()),
            Err(_) => Ok(()),
        })
        .and_then(|()| std::fs::rename(&tmp, p))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

/// `t[key] = v`: an existing value replaced where it is, with the comments
/// before and after it.
pub fn set_value(t: &mut dyn toml_edit::TableLike, key: &str, v: impl Into<toml_edit::Value>) {
    let mut v = v.into();
    if let Some(old) = t.get_mut(key).and_then(toml_edit::Item::as_value_mut) {
        *v.decor_mut() = old.decor().clone();
        *old = v;
        return;
    }
    t.insert(key, toml_edit::Item::Value(v));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_lookup() {
        let c = Config::default();
        assert_eq!(c.get("limit").0, "100");
        assert_eq!(c.get("timeout.call").0, "100"); // under the 120 s an agent's shell gives
        let t: toml::Table = toml::from_str("[timeout]\ncall = 5").unwrap();
        assert_eq!(
            lookup(&t, "timeout.call").map(value_text).as_deref(),
            Some("5")
        );
    }

    #[test]
    fn the_local_file_wins() {
        let d = tempfile::tempdir().unwrap();
        let shared = d.path().join(".rda.toml");
        let local = d.path().join(".rda.local.toml");
        let rule = |n: &str| format!("[[fold]]\nname = \"{n}\"\nmatch = \"a;\"\nreplace = \"\"\n");
        std::fs::write(
            &shared,
            format!("limit = 5\n[timeout]\ncall = 7\n{}", rule("s")),
        )
        .unwrap();
        std::fs::write(&local, format!("limit = 9\n{}", rule("l"))).unwrap();
        let c = Config::read(&d.path().join("none"), &[shared.clone(), local.clone()]).unwrap();
        assert_eq!(c.get("limit"), ("9".into(), Source::File(local)));
        assert_eq!(c.get("timeout.call"), ("7".into(), Source::File(shared)));
        let names: Vec<String> = c.folds(None).unwrap().into_iter().map(|f| f.name).collect();
        assert_eq!(names, ["s", "l"]);
    }

    #[test]
    fn a_key_with_a_dot_in_it_is_no_setting() {
        let mut out = Vec::new();
        let t = "\"nexus.cmd\" = \"x\"\nlimit = 3\n[timeout]\ncall = 7\n\"a.b\" = 1\n";
        unread(&t.parse().unwrap(), "", &mut out);
        assert_eq!(
            out,
            [
                "\"nexus.cmd\" (write it without the quotes)",
                "timeout.\"a.b\""
            ]
        );
    }

    #[test]
    fn write_and_read_back() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.toml");
        write_key(&p, "timeout.call", "7").unwrap();
        write_key(&p, "nexus.cmd", "/x/ida-nexus").unwrap();
        let t = read_table(&p).unwrap();
        assert_eq!(
            lookup(&t, "timeout.call").map(value_text).as_deref(),
            Some("7")
        );
        unset_key(&p, "timeout.call").unwrap();
        assert!(lookup(&read_table(&p).unwrap(), "timeout.call").is_none());
        assert!(write_key(&p, "nope", "1").is_err());
        assert!(write_key(&p, "limit", "x").is_err());
    }

    #[test]
    fn a_key_nothing_reads_goes_too() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.toml");
        let kept = "# mine\nlimit = 5\n";
        std::fs::write(&p, format!("{kept}[old]\none = \"x\"\ntwo = 2\n")).unwrap();
        let why = Config::read(&p, &[]).unwrap_err().to_string();
        assert!(why.contains("unknown setting old.one, old.two"), "{why}");
        assert!(
            why.ends_with("`rda cfg unset old.one` takes it out"),
            "{why}"
        );
        unset_key(&p, "old.one").unwrap();
        unset_key(&p, "old.two").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), kept);
        Config::read(&p, &[]).unwrap();
        assert!(unset_key(&p, "old.two").is_err());
        unset_key(&p, "timeout.call").unwrap(); // a setting's, though not there
        std::fs::write(&p, "[db]\nhello = \"/x/hello\"\n").unwrap();
        assert!(unset_key(&p, "db").is_err() && unset_key(&p, "db.hello").is_err());
    }

    #[test]
    fn write_key_keeps_the_rest_of_the_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(".rda.toml");
        let text = "# settings\nlimit = 100 # rows\n\n[timeout]\ncall = 5\n\n# a rule\n[[fold]]\nname = \"x\"\nmatch = \"\"\"\na;\n\"\"\"\nreplace = \"\"\n";
        std::fs::write(&p, text).unwrap();
        write_key(&p, "limit", "200").unwrap();
        write_key(&p, "timeout.call", "7").unwrap();
        let got = std::fs::read_to_string(&p).unwrap();
        assert_eq!(
            got,
            text.replace("100 #", "200 #")
                .replace("call = 5", "call = 7")
        );
        unset_key(&p, "timeout.call").unwrap();
        assert!(!read_doc(&p).unwrap().to_string().contains("call"));
    }

    #[test]
    fn fold_rules_by_database() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(".rda.toml");
        std::fs::write(
            &p,
            r#"
[[fold]]
name = "lock"
match = "lock($l);"
replace = "LOCK($l);"
db = ["firmware_*", "pmp"]

[[fold]]
name = "debug"
match = "if ( debug ) ..."
replace = ""
"#,
        )
        .unwrap();
        let c = Config::read(&d.path().join("none"), std::slice::from_ref(&p)).unwrap();
        let names = |a: Option<&str>| -> Vec<String> {
            c.folds(a).unwrap().into_iter().map(|f| f.name).collect()
        };
        assert_eq!(names(Some("firmware_12")), ["lock", "debug"]);
        assert_eq!(names(Some("pmp")), ["lock", "debug"]);
        assert_eq!(names(Some("kext")), ["debug"]);
        assert_eq!(names(None), ["debug"]); // a database no alias names
        std::fs::write(&p, "[[fold]]\nname = \"x\"\nmatch = \"a;\"\nreplace = 1\n").unwrap();
        let e = Config::read(&d.path().join("none"), std::slice::from_ref(&p))
            .unwrap()
            .folds(None)
            .unwrap_err();
        assert!(
            e.to_string()
                .contains("[[fold]] 1: replace must be a string"),
            "{e}"
        );
        assert!(glob("a*b?", "axxbc") && !glob("a*b", "ab_") && glob("*", ""));
    }
}
