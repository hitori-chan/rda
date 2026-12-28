//! End-to-end tests: the real `rda` binary, a real IDA through ida-nexus.
//!
//! A missing IDA or ida-nexus fails them (CONTRIBUTING.md, rule 1); they are
//! never skipped. Each test has its own data, cache, config and nexus
//! state directories, so it never touches a developer's databases or IDA
//! processes. A guard stops a test's IDA processes when it ends, passed or
//! not, without saving: a test closes a database only where the close is
//! what it checks. Commands are written as `rda batch` lines.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value as Json, json};

mod accesses;
mod basics;
mod calls;
mod code;
mod cxx;
mod diff;
mod export;
mod firmware;
mod functions;
mod golang;
mod kept;
mod linux;
mod objc;
mod patches;
mod store;
mod unsaved;
mod worker;
mod write;

/// A command line: one string, split as `rda batch` splits a line, or its
/// words (one computed in the test).
trait Argv {
    fn argv(&self) -> Vec<String>;
}

impl Argv for &str {
    fn argv(&self) -> Vec<String> {
        rda::cmds::tools::split(self).unwrap()
    }
}

impl Argv for &String {
    fn argv(&self) -> Vec<String> {
        self.as_str().argv()
    }
}

impl<const N: usize> Argv for &[&str; N] {
    fn argv(&self) -> Vec<String> {
        self.iter().map(|w| (*w).to_string()).collect()
    }
}

impl Argv for Vec<String> {
    fn argv(&self) -> Vec<String> {
        self.clone()
    }
}

/// A finished command.
#[derive(Debug)]
struct Run {
    code: i32,
    out: String,
    err: String,
}

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new(fixtures: &[&str]) -> Env {
        let dir = tempfile::Builder::new()
            .prefix("rda-e2e-")
            .tempdir()
            .unwrap();
        // one above would be every test's workspace, its databases theirs
        if let Some(above) = rda::workspace::find(dir.path()) {
            panic!(
                "a .rda.toml in {}, above the tests' directories: move it, or set TMPDIR elsewhere",
                above.display()
            );
        }
        for d in ["data", "cache", "config", "nexus", "work"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        for f in fixtures {
            std::fs::copy(src.join(f), dir.path().join("work").join(f)).unwrap();
        }
        Env { dir }
    }

    fn work(&self) -> PathBuf {
        self.dir.path().join("work")
    }

    /// A file in the work directory.
    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.work().join(name)).unwrap()
    }

    fn cmd(&self, a: impl Argv) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rda"));
        c.args(a.argv())
            .current_dir(self.work())
            .env("XDG_DATA_HOME", self.dir.path().join("data"))
            .env("XDG_CACHE_HOME", self.dir.path().join("cache"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("IDA_NEXUS_STATE_DIR", self.dir.path().join("nexus"))
            .env("RDA_FORMAT", "jsonl") // the rows parsed here; `auto` (compact piped) has its own test
            .stdin(Stdio::null());
        c
    }

    /// `c` with `text` on its stdin.
    fn finish(mut c: Command, text: &str) -> Run {
        use std::io::Write;
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        // a command that exits without reading it: a broken pipe, no matter
        let _ = child.stdin.take().unwrap().write_all(text.as_bytes());
        let o = child.wait_with_output().unwrap();
        Run {
            code: o.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy_owned(o.stdout),
            err: String::from_utf8_lossy_owned(o.stderr),
        }
    }

    fn run(&self, a: impl Argv) -> Run {
        Env::finish(self.cmd(a), "")
    }

    fn input(&self, a: impl Argv, text: &str) -> Run {
        Env::finish(self.cmd(a), text)
    }

    /// With the environment variable `k` set to `v`.
    fn run_with(&self, a: impl Argv, (k, v): (&str, &str)) -> Run {
        let mut c = self.cmd(a);
        c.env(k, v);
        Env::finish(c, "")
    }

    /// stdout of a command that must succeed, with every recovery pass.
    #[track_caller]
    fn ok(&self, a: impl Argv) -> String {
        let a = a.argv();
        let r = self.run(a.clone());
        let whole = r.code == 0 && !r.err.contains(" stopped on an error");
        assert!(whole, "rda {}: {r:?}", a.join(" "));
        r.out
    }

    #[track_caller]
    fn rows(&self, a: impl Argv) -> Vec<Json> {
        jsonl(&self.ok(a))
    }

    #[track_caller]
    fn obj(&self, a: impl Argv) -> Json {
        let mut a = a.argv();
        a.extend(["-o".into(), "json".into()]);
        serde_json::from_str(&self.ok(a)).unwrap()
    }

    /// stderr of a command that must fail with `code`, saying each of `has`.
    #[track_caller]
    fn fails(&self, a: impl Argv, code: i32, has: &[&str]) -> String {
        let a = a.argv();
        let r = self.run(a.clone());
        assert_eq!(r.code, code, "rda {}: {r:?}", a.join(" "));
        self::has(&r.err, has);
        r.err
    }
}

impl Drop for Env {
    /// Stop every IDA process this test started, even after a panic: also
    /// one that starts or ends, which has no record in `nexus/instances`.
    fn drop(&mut self) {
        let dir = self.dir.path().to_str().unwrap();
        for _ in 0..50 {
            let left = processes_with(dir);
            if left.is_empty() {
                return;
            }
            for pid in left {
                // SAFETY: a process with this test's directory in its command line.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

/// Rows printed as JSON lines.
fn jsonl(text: &str) -> Vec<Json> {
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}")))
        .collect()
}

/// `text` holds each of `parts`.
#[track_caller]
fn has(text: &str, parts: &[&str]) {
    for p in parts {
        assert!(text.contains(p), "{p:?} not in:\n{text}");
    }
}

/// None of `parts` is in `text`.
#[track_caller]
fn lacks(text: &str, parts: &[&str]) {
    for p in parts {
        assert!(!text.contains(p), "{p:?} in:\n{text}");
    }
}

/// A row's fields `keys` (space-separated), joined by spaces: a string as
/// it is, any other value as JSON, `-` for none.
fn pick(row: &Json, keys: &str) -> String {
    keys.split(' ')
        .map(|k| match &row[k] {
            Json::Null => "-".to_string(),
            Json::String(s) => s.clone(),
            v => v.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `pick` of each row.
fn col(rows: &[Json], keys: &str) -> Vec<String> {
    rows.iter().map(|r| pick(r, keys)).collect()
}

/// The functions rows come from, by their `loc` (`main+0x12`): xref and
/// find rows show `function` only with --fields.
fn loc_fns(rows: &[Json]) -> Vec<String> {
    rows.iter()
        .filter_map(|r| r["loc"].as_str())
        .map(|l| l.rsplit_once('+').map_or(l, |(f, _)| f).to_string())
        .collect()
}

/// The members of local type `name` (`name: type`), by `py`.
fn members(e: &Env, name: &str) -> Vec<String> {
    let code = format!(
        "t = ida_typeinf.tinfo_t(); t.get_named_type(None, {name:?}); u = ida_typeinf.udt_type_data_t(); t.get_udt_details(u); [m.name + ': ' + str(m.type) for m in u]"
    );
    let v = e.obj(&["py", &code]);
    v.as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_string())
        .collect()
}

fn member_names(e: &Env, name: &str) -> Vec<String> {
    members(e, name)
        .iter()
        .map(|m| m.split(':').next().unwrap().to_string())
        .collect()
}

/// The processes that have `text` in their command line.
fn processes_with(text: &str) -> Vec<libc::pid_t> {
    let all = std::fs::read_dir("/proc").unwrap().flatten();
    all.filter_map(|p| {
        let pid = p.file_name().to_str()?.parse().ok()?;
        let line = std::fs::read(p.path().join("cmdline")).ok()?;
        String::from_utf8_lossy(&line).contains(text).then_some(pid)
    })
    .collect()
}
