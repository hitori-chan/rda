//! `py`, `batch`, `cfg`, `doctor`.

use std::path::Path;
use std::process::Command;

use serde_json::{Value as Json, json};

use super::{Sessions, list_local, message, object};
use crate::app::App;
use crate::cli::{self, CfgCmd, PyArgs};
use crate::config::{self, KEYS};
use crate::error::{Error, Result};
use crate::render::{self, Format};
use crate::session::{self, Session};
use crate::{nexus, pkg, store};

/// The workspace's script directory (`scripts_dir`), relative to the file
/// setting it.
fn scripts(app: &App) -> Option<std::path::PathBuf> {
    let (v, src) = app.config.get("scripts_dir");
    if v.is_empty() {
        return None;
    }
    let p = std::path::PathBuf::from(&v);
    let base = match src {
        _ if p.is_absolute() => None,
        config::Source::File(f) => f.parent().map(Path::to_path_buf),
        _ => std::env::current_dir().ok(),
    };
    Some(match base {
        Some(d) => d.join(p),
        None => p,
    })
}

/// `-F FILE`: the file, else FILE or FILE.py in the script directory.
fn script(file: &Path, dir: Option<&Path>) -> Result<std::path::PathBuf> {
    if file.as_os_str() == "-" || file.exists() {
        return Ok(file.to_path_buf());
    }
    let named = dir
        .filter(|_| file.components().count() == 1)
        .and_then(|d| {
            [d.join(file), d.join(format!("{}.py", file.display()))]
                .into_iter()
                .find(|p| p.is_file())
        });
    named.ok_or_else(|| {
        Error::Usage(match dir {
            Some(d) => format!(
                "{0}: no such file here, nor {0}(.py) in the scripts directory {1}",
                file.display(),
                d.display()
            ),
            None => format!(
                "{}: no such file (a workspace's `scripts_dir` names a directory -F looks in: rda help workspace)",
                file.display()
            ),
        })
    })
}

pub fn py(app: &App, s: &Session, a: &PyArgs) -> Result<String> {
    let dir = scripts(app);
    let file = a
        .file
        .as_deref()
        .map(|f| script(f, dir.as_deref()))
        .transpose()?;
    let code = super::input_text(
        a.code.as_deref(),
        file.as_deref(),
        "py takes CODE, -F FILE, or the code on stdin (-)",
    )?;
    let name = file
        .as_deref()
        .filter(|f| f.as_os_str() != "-")
        .map(|f| f.display().to_string());
    let paths: Vec<String> = dir
        .filter(|d| d.is_dir())
        .map(|d| d.display().to_string())
        .into_iter()
        .collect();
    let r = s.call(
        "py",
        json!({"code": code, "argv": a.args, "file": name, "paths": paths, "cwd": app.cwd}),
        None,
    )?;
    let mut out = r.stdout;
    if !r.stderr.is_empty() {
        session::say(&r.stderr);
    }
    let v = r.value;
    if let Some(rows) = v.get("rows").and_then(Json::as_array) {
        out.push_str(&list_local(app, rows.clone(), &a.q, false)?);
    } else if let Some(d) = v.get("data") {
        out.push_str(&object(app, d)?);
    } else if let Some(t) = v.get("text").and_then(Json::as_str) {
        out.push_str(t);
        if !t.is_empty() && !t.ends_with('\n') {
            out.push('\n');
        }
    } else if let Some(x) = v.get("value") {
        match x {
            Json::String(s) => out.push_str(s),
            other => out.push_str(&other.to_string()),
        }
        out.push('\n');
    }
    Ok(out)
}

/// Split a line as a shell would (quotes, backslashes, a comment from a
/// word that starts with `#`), without expansion.
pub fn split(line: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut any = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '$' if chars.clone().next() == Some('\'') => {
                // bash's $'…': \n, \t, \r, \\, \', \xHH
                chars.next();
                any = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some('\\') => match chars.next() {
                            Some('n') => cur.push('\n'),
                            Some('t') => cur.push('\t'),
                            Some('r') => cur.push('\r'),
                            Some('x') => {
                                let h: String = chars.by_ref().take(2).collect();
                                let b = u8::from_str_radix(&h, 16)
                                    .map_err(|_| Error::Usage(format!("bad \\x{h} in: {line}")))?;
                                cur.push(char::from(b));
                            }
                            Some(x) => cur.push(x),
                            None => return Err(Error::Usage(format!("unclosed $' in: {line}"))),
                        },
                        Some(x) => cur.push(x),
                        None => return Err(Error::Usage(format!("unclosed $' in: {line}"))),
                    }
                }
            }
            '#' if !any && cur.is_empty() => break,
            '\'' => {
                any = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(x) => cur.push(x),
                        None => return Err(Error::Usage(format!("unclosed ' in: {line}"))),
                    }
                }
            }
            '"' => {
                any = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(x @ ('"' | '\\' | '$' | '`')) => cur.push(x),
                            Some(x) => {
                                cur.push('\\');
                                cur.push(x);
                            }
                            None => return Err(Error::Usage(format!("unclosed \" in: {line}"))),
                        },
                        Some(x) => cur.push(x),
                        None => return Err(Error::Usage(format!("unclosed \" in: {line}"))),
                    }
                }
            }
            '\\' => {
                if let Some(x) = chars.next() {
                    cur.push(x);
                    any = true;
                }
            }
            c if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

/// One command per line (`#` comments), each under a `# line` header; the
/// IDA processes stay leased for the whole batch.
pub fn batch(
    app: &App,
    sessions: &mut Sessions,
    file: Option<&Path>,
    keep_going: bool,
) -> Result<String> {
    let text = super::input_text(None, file, "batch takes FILE, or the commands on stdin (-)")?;
    let mut failed = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let header = format!("# {line}\n");
        let result = split(line)
            .and_then(|mut words| {
                if words.first().is_some_and(|w| w == "rda") {
                    words.remove(0);
                }
                words.insert(0, "rda".into());
                cli::try_parse_from(&words).map_err(|e| {
                    Error::Usage(e.to_string().lines().next().unwrap_or("").to_string())
                })
            })
            .and_then(|mut c| {
                if matches!(c.command, crate::cli::Commands::Batch { .. }) {
                    return Err(Error::Usage("batch inside a batch".into()));
                }
                // The batch's own flags apply where the line sets none.
                c.db = c.db.or_else(|| app.cli.db.clone());
                if c.format.is_none() && !c.json {
                    c.format = app.cli.format;
                    c.json = app.cli.json;
                }
                c.quiet |= app.cli.quiet;
                c.timeout = c.timeout.or(app.cli.timeout);
                let mut line_app = App::new(c)?;
                line_app.paged = false; // its output follows its header
                super::run(&line_app, sessions)
            });
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(header.as_bytes());
        let result = match result {
            Err(Error::Cut { rows, why }) => {
                let _ = stdout.write_all(rows.as_bytes());
                let _ = stdout.flush();
                session::notes_after();
                Err(*why)
            }
            r => r,
        };
        match result {
            Ok(out) => {
                let _ = stdout.write_all(out.as_bytes());
                let _ = stdout.flush();
                session::notes_after();
                if crate::interrupt::requested() {
                    return Err(Error::Interrupted); // this one was done before it
                }
            }
            Err(Error::Interrupted) => return Err(Error::Interrupted), // Ctrl-C stops the batch
            Err(e) => {
                drop(stdout);
                let e = session::printable(&e.to_string());
                session::say(&format!("error: line {}: {e}\n", n + 1));
                failed.push(n + 1);
                if !keep_going {
                    return Err(Error::Other(format!("batch stopped at line {}", n + 1)));
                }
            }
        }
    }
    if failed.is_empty() {
        Ok(String::new())
    } else {
        let lines: Vec<String> = failed.iter().map(ToString::to_string).collect();
        Err(Error::Other(format!(
            "{} failed: line{} {}",
            if failed.len() == 1 {
                "1 command".to_string()
            } else {
                format!("{} commands", failed.len())
            },
            if failed.len() == 1 { "" } else { "s" },
            lines.join(", ")
        )))
    }
}

pub fn cfg(app: &App, action: Option<&CfgCmd>) -> Result<String> {
    let file_for = |local: bool| {
        if local {
            app.ws.shared_file(&app.cwd)
        } else {
            config::global_file()
        }
    };
    match action {
        None | Some(CfgCmd::Ls) => {
            let rows: Vec<Json> = KEYS
                .iter()
                .map(|k| {
                    let (v, src) = app.config.get(k.name);
                    json!({"key": k.name, "value": v, "source": config::source_text(&src), "doc": k.doc})
                })
                .collect();
            list_local(app, rows, &cli::QueryOpts::default(), false)
        }
        Some(CfgCmd::Get { key }) => {
            config::find_key(key).ok_or_else(|| {
                Error::Usage(format!("unknown setting {key:?} (`rda cfg` lists them)"))
            })?;
            Ok(session::message(&app.config.get(key).0) + "\n")
        }
        Some(CfgCmd::Set { key, value, local }) => {
            if *local && config::find_key(key).is_some_and(|k| k.kind == config::Kind::Program) {
                return Err(Error::Usage(config::not_here(key)));
            }
            let file = file_for(*local);
            config::write_key(&file, key, Some(value))?;
            Ok(message(
                app,
                &format!("{key} = {value} ({})", file.display()),
            ))
        }
        Some(CfgCmd::Unset { key, local }) => {
            let file = file_for(*local);
            config::write_key(&file, key, None)?;
            Ok(message(app, &format!("{key} unset ({})", file.display())))
        }
    }
}

/// Prints the ida-nexus release and its registry protocol.
const NEXUS_VERSION: &str = "import importlib.metadata as m; from ida_nexus import _registry as r; print(m.version('ida-nexus'), r.PROTOCOL_VERSION)";

pub fn doctor(app: &App) -> Result<String> {
    let mut rows = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let mut check = |name: &str, ok: bool, detail: String| {
        if !ok {
            failed.push(name.to_string());
        }
        rows.push(json!({"check": name, "ok": if ok { "ok" } else { "FAIL" }, "detail": detail}));
    };
    check("rda", true, this_rda());
    let nexus_cmd = app.config.text("nexus.cmd");
    // The release and the protocol it speaks, from the Python it runs with.
    let release = Command::new(crate::idacheck::python(Path::new(&nexus_cmd)))
        .args(["-I", "-c", NEXUS_VERSION])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let out = String::from_utf8_lossy_owned(o.stdout);
            let (v, p) = out.trim().split_once(' ')?;
            Some((v.to_string(), p.parse::<u64>().ok()?))
        });
    // The program, when it is not the one on PATH.
    let at = if nexus_cmd == "ida-nexus" {
        String::new()
    } else {
        format!(" ({nexus_cmd})")
    };
    let probe = nexus::elsewhere(Path::new(&nexus_cmd))
        .args(["worker", "--probe"])
        .output();
    match (probe, release) {
        (Ok(_), Some((v, p))) if p != nexus::PROTOCOL => check(
            "ida-nexus",
            false,
            format!(
                "{v} speaks protocol {p}, not {}: install ida-nexus {}{at}",
                nexus::PROTOCOL,
                nexus::VERSION
            ),
        ),
        (Ok(o), release) if o.status.success() => check(
            "ida-nexus",
            true,
            match release {
                Some((v, p)) => format!("{v}, protocol {p}: idalib starts{at}"),
                None => format!("idalib starts{at}"),
            },
        ),
        (Ok(o), _) => {
            let printed = String::from_utf8_lossy(&o.stderr);
            let why = crate::idacheck::not_set_up(&printed, std::env::var_os("IDADIR").as_deref())
                .unwrap_or_else(|| {
                    let last = printed.lines().last().unwrap_or("").trim();
                    format!("{nexus_cmd} worker --probe failed: {last}")
                });
            check("ida-nexus", false, why);
        }
        (Err(e), _) => check(
            "ida-nexus",
            false,
            format!(
                "{nexus_cmd}: {e} (install ida-nexus {}, or say where it is: `rda cfg set nexus.cmd PATH`)",
                nexus::VERSION
            ),
        ),
    }
    let (install, from) = ida_dir();
    match install {
        Some(d) if Path::new(&d).join("libida.so").is_file() => check("IDA", true, d),
        Some(d) => check("IDA", false, format!("{d} (from {from}) has no libida.so")),
        None => check(
            "IDA",
            false,
            format!(
                "no ida-install-dir in {from}: `{}` writes it",
                crate::idacheck::ACTIVATE
            ),
        ),
    }
    let state = nexus::state_dir();
    check(
        "nexus state",
        state.is_dir() || !state.exists(),
        state.display().to_string(),
    );
    let live = nexus::instances().len();
    let other = nexus::foreign_versions(None);
    check(
        "IDA processes",
        true,
        match other.as_slice() {
            [] => format!("{live} live (any client's)"),
            [v, ..] => format!(
                "{live} live (any client's); {} more of ida-nexus protocol {v}, which rda can't reach: each exits when idle",
                other.len()
            ),
        },
    );
    for (name, dir) in [
        ("database store", store::root()),
        ("package cache", pkg::cache_dir()),
    ] {
        let ok = std::fs::create_dir_all(&dir).is_ok();
        check(name, ok, dir.display().to_string());
    }
    check("package", true, pkg::module());
    match super::gui::state() {
        (true, true) => check("gui plugin", true, super::gui::plugin_dir().display().to_string()),
        (true, false) => check(
            "gui plugin",
            false,
            format!("{} is another rda's: `rda gui install`", super::gui::plugin_dir().display()),
        ),
        (false, _) => rows.push(json!({"check": "gui plugin", "ok": "-", "detail": "not installed: `rda gui install` shares the GUI's database with rda"})),
    }
    // what some commands need: `-` where it is missing, no failure
    let mut optional = |name: &str, found: std::result::Result<String, String>, needs: &str| {
        let (ok, detail) = match found {
            Ok(d) => ("ok", d),
            Err(e) => ("-", format!("{e}: {needs}")),
        };
        rows.push(json!({"check": name, "ok": ok, "detail": detail}));
    };
    for (what, key, found) in super::matches::tools(app) {
        optional(
            what,
            found,
            &format!("`rda diff prog`, `diff addr` and `export --for` need it (`{key}`)"),
        );
    }
    let mc = app.config.text("patch.llvm_mc");
    optional(
        "llvm-mc",
        version(&mc),
        "`rda patch asm` needs it (`patch.llvm_mc`)",
    );
    let out = render::render(
        &rows,
        app.format(Some(Format::Table)).unwrap_or(Format::Table),
    )?;
    if failed.is_empty() {
        return Ok(out);
    }
    let _ = std::io::Write::write_all(&mut std::io::stdout(), out.as_bytes()); // the reader may be gone (`| head`)
    let why = format!("doctor: {} failed", failed.join(", "));
    Err(if failed.iter().any(|f| f == "IDA" || f == "ida-nexus") {
        Error::NoIda(why)
    } else {
        Error::Other(why)
    })
}

/// Where idalib looks for IDA, as its Python does (`idapro/config.py`), and
/// what says so: `$IDADIR`, else the file its activation script writes.
fn ida_dir() -> (Option<String>, String) {
    let set = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    if let Some(d) = set("IDADIR") {
        return (Some(d), "$IDADIR".into());
    }
    let file = super::gui::user_dir().join("ida-config.json");
    let dir = std::fs::read_to_string(&file)
        .ok()
        .and_then(|t| serde_json::from_str::<Json>(&t).ok())
        .and_then(|v| Some(v.pointer("/Paths/ida-install-dir")?.as_str()?.to_string()))
        .filter(|d| !d.is_empty());
    (dir, file.display().to_string())
}

/// The line of `program --version` that holds its version, and the
/// program; or why it doesn't run.
pub fn version(program: &str) -> std::result::Result<String, String> {
    match Command::new(program).arg("--version").output() {
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout);
            let line = out
                .lines()
                .map(str::trim)
                .find(|l| l.contains(|c: char| c.is_ascii_digit()));
            if line.is_none() && !o.status.success() {
                let why = String::from_utf8_lossy(&o.stderr);
                let why = why.lines().next().unwrap_or("no word on why");
                return Err(format!("{program} --version fails ({}): {why}", o.status));
            }
            Ok(line.map_or_else(|| program.into(), |l| format!("{l} ({program})")))
        }
        Err(e) => Err(format!("cannot run {program}: {e}")),
    }
}

/// This rda's version and file, and the other `rda`s on PATH: which one
/// `rda` runs.
fn this_rda() -> String {
    let me = std::env::current_exe().ok();
    let canon = |p: &Path| std::fs::canonicalize(p).ok();
    let mine = me.as_deref().and_then(canon);
    let others: Vec<String> = std::env::var_os("PATH")
        .map_or_default(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .into_iter()
        .map(|d| d.join("rda"))
        .filter(|p| p.is_file() && canon(p) != mine)
        .map(|p| p.display().to_string())
        .collect();
    let at = me.map_or_else(|| "?".into(), |p| p.display().to_string());
    let mut s = format!("{} at {at}", env!("CARGO_PKG_VERSION"));
    if !others.is_empty() {
        s.push_str(&format!("; on PATH too: {}", others.join(", ")));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::{split, version};

    #[test]
    fn a_program_that_fails_has_no_version() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("tool");
        std::fs::write(&tool, "#!/bin/sh\necho 'no libtool.so' >&2\nexit 127\n").unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let why = version(tool.to_str().unwrap()).unwrap_err();
        assert!(
            why.contains("127") && why.ends_with("no libtool.so"),
            "{why}"
        );
    }

    #[test]
    fn splits_like_a_shell() {
        assert_eq!(split("dis main -n 5").unwrap(), ["dis", "main", "-n", "5"]);
        assert_eq!(
            split(r#"py "print('a b')""#).unwrap(),
            ["py", "print('a b')"]
        );
        assert_eq!(
            split("fn ls -f 'name ~ x'").unwrap(),
            ["fn", "ls", "-f", "name ~ x"]
        );
        assert_eq!(split(r"a\ b ''").unwrap(), ["a b", ""]);
        assert_eq!(
            split(r"cmt set 401000 $'two\nlines, it\'s \x41'").unwrap(),
            ["cmt", "set", "401000", "two\nlines, it's A"]
        );
        assert_eq!(split("x 'it'\\''s'").unwrap(), ["x", "it's"]);
        assert!(split("x 'y").is_err());
        // a word that starts with # begins a comment; within one it is text
        assert_eq!(
            split("cfg get limit # why").unwrap(),
            ["cfg", "get", "limit"]
        );
        assert_eq!(
            split("find c '#define' a#b").unwrap(),
            ["find", "c", "#define", "a#b"]
        );
    }
}
