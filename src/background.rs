//! Builds that go on after their command: a read whose slices run out of
//! its time (`find insn` indexing a kernel, `find c` decompiling every
//! function) leaves a detached `rda` finishing them in the same IDA
//! process, slice by slice as any client, so the next command finds the
//! index or the C ready. It never starts an IDA process: one gone ends
//! it. Each records what it does in `$XDG_CACHE_HOME/rda/jobs/PID.json`
//! (`rda status`); `rda close` stops it, as ida-nexus closes a worker only
//! when its last lease goes.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value as Json, json};

use crate::error::{Error, Result};
use crate::session::{Opts, Session};
use crate::store::Db;
use crate::{nexus, pkg};

/// The variable a background run finds its job in.
pub const ENV: &str = "RDA_BACKGROUND";

/// The longest a build goes on in the background (`find c` estimates
/// hours on a kernelcache): past this, the command just stops.
pub const MAX: f64 = 1800.0;

fn dir() -> PathBuf {
    pkg::cache_dir().join("jobs")
}

/// A build going on: its process, database, command (and its arguments
/// as asked, before any slice's state) and progress.
#[derive(Debug, Clone)]
pub struct Job {
    pub pid: u32,
    /// When the process started (`worker::starttime`): its pid may be
    /// another's once it is gone.
    started: u64,
    pub idb: PathBuf,
    pub database: String,
    pub cmd: String,
    pub asked: Json,
    pub progress: String,
}

/// Start finishing `cmd` (`asked`, at its slice in `args`) in the
/// background: the new process's id.
pub fn start(s: &Session, cmd: &str, asked: &Json, args: &Json) -> Result<u32> {
    use std::os::unix::process::CommandExt;
    let spec = json!({
        "idb": s.db.idb,
        "database": s.opts.alias.clone().unwrap_or_else(|| s.db.name()),
        "cmd": cmd,
        "asked": asked,
        "args": args,
        "argv": crate::session::origin(),
        "nexus": s.opts.nexus,
        "idle": s.opts.idle,
        "open_timeout": s.opts.open_timeout,
    });
    let exe = std::env::current_exe().map_err(|e| Error::Other(format!("rda's own path: {e}")))?;
    let mut c = std::process::Command::new(exe);
    c.env(ENV, spec.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: setsid is async-signal-safe; the job outlives this command.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let child = c
        .spawn()
        .map_err(|e| Error::Other(format!("start a background build: {e}")))?;
    Ok(child.id())
}

/// The background process: the job in `spec`, to its end. Its exit code.
#[must_use]
pub fn run(spec: &str) -> i32 {
    match finish(spec) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn finish(spec: &str) -> Result<()> {
    let v: Json = serde_json::from_str(spec).map_err(|e| Error::Other(e.to_string()))?;
    let str_of = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    let idb = PathBuf::from(str_of("idb"));
    let db = Db::of_idb(idb.clone());
    let opts = Opts {
        timeout: 0.0,
        open_timeout: v["open_timeout"].as_f64().unwrap_or(0.0),
        idle: v["idle"].as_u64().unwrap_or(1800),
        max: 0,
        spawn_wait: Duration::ZERO,
        close_wait: None,
        nexus: PathBuf::from(str_of("nexus")),
        quiet: true,
        verbose: 0,
        alias: None,
        load: Vec::new(),
    };
    let job = Job {
        pid: std::process::id(),
        started: crate::worker::starttime(std::process::id()).unwrap_or(0),
        idb,
        database: str_of("database"),
        cmd: str_of("cmd"),
        asked: v["asked"].clone(),
        progress: String::new(),
    };
    crate::session::set_origin(&str_of("argv"));
    let file = dir().join(format!("{}.json", job.pid));
    std::fs::create_dir_all(dir()).map_err(|e| Error::Other(e.to_string()))?;
    record(&file, &job);
    let cmd = job.cmd.clone();
    let r = Session::attach(&db, opts).and_then(|mut s| {
        let (file, job) = (file.clone(), job.clone());
        s.on_progress = Some(Box::new(move |p: &str| {
            record(
                &file,
                &Job {
                    progress: p.to_string(),
                    ..job.clone()
                },
            );
        }));
        s.call(&cmd, v["args"].clone(), Some(0.0)).map(|_| ())
    });
    let _ = std::fs::remove_file(&file);
    r
}

fn record(file: &Path, j: &Job) {
    let v = json!({"pid": j.pid, "started": j.started, "idb": j.idb, "database": j.database, "cmd": j.cmd, "asked": j.asked, "progress": j.progress});
    let tmp = file.with_extension("tmp");
    if std::fs::write(&tmp, v.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, file);
    }
}

/// The builds going on (a record whose process is gone is deleted).
#[must_use]
pub fn running() -> Vec<Job> {
    let Ok(rd) = std::fs::read_dir(dir()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Some(v) = std::fs::read_to_string(&p)
            .ok()
            .and_then(|t| serde_json::from_str::<Json>(&t).ok())
        else {
            continue;
        };
        let pid = v["pid"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .unwrap_or(0);
        let started = v["started"].as_u64().unwrap_or(0);
        if !alive(pid, started) {
            let _ = std::fs::remove_file(&p);
            continue;
        }
        let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        out.push(Job {
            pid,
            started,
            idb: PathBuf::from(s("idb")),
            database: s("database"),
            cmd: s("cmd"),
            asked: v["asked"].clone(),
            progress: s("progress"),
        });
    }
    out.sort_by_key(|j| j.pid);
    out
}

/// The builds going on in `idb`'s IDA process.
#[must_use]
pub fn of(idb: &Path) -> Vec<Job> {
    let key = nexus::idb_key(idb);
    running()
        .into_iter()
        .filter(|j| nexus::idb_key(&j.idb) == key)
        .collect()
}

/// The build going on in `idb`'s IDA process for `cmd` asked as `asked`:
/// the same command again joins it rather than start another.
#[must_use]
pub fn same(idb: &Path, cmd: &str, asked: &Json) -> Option<Job> {
    let want = build_of(cmd, asked);
    of(idb)
        .into_iter()
        .find(|j| j.cmd == cmd && build_of(cmd, &j.asked) == want)
}

/// What a command asks that its build doesn't depend on: two commands
/// differing in these alone share one build (`find c` of two patterns
/// decompiles the same functions; `find insn` and `find const` read the
/// same index).
fn answer_only(cmd: &str) -> &'static [&'static str] {
    match cmd {
        "find_c" | "find_insn" => &["pattern", "regex"],
        "find_const" => &["value", "size", "halves"],
        _ => &[],
    }
}

/// `asked` without what its answer alone depends on.
fn build_of(cmd: &str, asked: &Json) -> Json {
    let mut a = asked.clone();
    if let Some(o) = a.as_object_mut() {
        for k in answer_only(cmd) {
            o.remove(*k);
        }
    }
    a
}

/// Stop the builds going on in `idb`'s IDA process (each cancels its
/// operation and releases its lease), waiting up to 5 s for them.
pub fn stop(idb: &Path) {
    let jobs = of(idb);
    for j in &jobs {
        signal(j.pid, libc::SIGTERM);
    }
    let t0 = std::time::Instant::now();
    while jobs.iter().any(|j| alive(j.pid, j.started)) && t0.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The job's process runs still: `pid`, started when it was.
fn alive(pid: u32, started: u64) -> bool {
    pid != 0 && crate::worker::starttime(pid) == Some(started)
}

/// Send `sig` to the process `pid`. Only ever one process: a record's pid
/// of 0 or past `i32::MAX` would be `kill`'s process group or every
/// process of the user.
fn signal(pid: u32, sig: libc::c_int) {
    if let Ok(p) = libc::pid_t::try_from(pid)
        && p > 0
    {
        // SAFETY: kill on a single process's pid.
        unsafe { libc::kill(p, sig) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_is_shared_by_what_it_builds() {
        let c =
            |p: &str, f: &str| json!({"pattern": p, "regex": false, "opened": [], "function": f});
        assert_eq!(
            build_of("find_c", &c("a", "")),
            build_of("find_c", &c("b", ""))
        );
        assert_ne!(
            build_of("find_c", &c("a", "")),
            build_of("find_c", &c("a", "x"))
        );
        let i = |p: &str, s: Json| json!({"pattern": p, "regex": true, "start": s});
        assert_eq!(
            build_of("find_insn", &i("a", Json::Null)),
            build_of("find_insn", &i("b", Json::Null))
        );
        assert_ne!(
            build_of("find_insn", &i("a", Json::Null)),
            build_of("find_insn", &i("a", json!(16)))
        );
        let x = |t: &str| json!({"target": t});
        assert_ne!(build_of("xref_to", &x("a")), build_of("xref_to", &x("b")));
    }
}
