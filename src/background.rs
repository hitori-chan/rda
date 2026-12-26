//! Builds that go on after their command: a read whose slices run out of
//! its time (`find insn` indexing a kernel, `find c` decompiling every
//! function), or that SIGTERM stops, leaves a detached `rda` finishing them
//! (after SIGTERM the recovery passes too) in the same IDA process, slice
//! by slice as any client, so the next command finds the index or the C
//! ready. It never starts an IDA process: one gone ends it. Each records
//! what it does in `$XDG_CACHE_HOME/rda/jobs/PID.json` (`rda status`);
//! `rda close` stops it, as ida-nexus closes a worker only when its last
//! lease goes.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::{Value as Json, json};

use crate::error::{Error, Result};
use crate::session::{Opts, Session};
use crate::store::Db;
use crate::{nexus, pkg};

/// The variable that makes a run a background one; its job is on stdin
/// (a slice's state can outgrow what a variable holds).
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
    /// The command that started it, as typed.
    pub argv: String,
    pub progress: String,
}

impl Job {
    /// The job in `spec`, run by the process `pid`.
    fn of(spec: &Json, pid: u32, started: u64) -> Job {
        let s = |k: &str| spec[k].as_str().unwrap_or_default().to_string();
        Job {
            pid,
            started,
            idb: PathBuf::from(s("idb")),
            database: s("database"),
            cmd: s("cmd"),
            asked: spec["asked"].clone(),
            argv: s("argv"),
            progress: String::new(),
        }
    }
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
        "spawn_wait": s.opts.spawn_wait.as_secs_f64(),
    });
    let exe = std::env::current_exe().map_err(|e| Error::Other(format!("rda's own path: {e}")))?;
    let mut c = std::process::Command::new(exe);
    c.env(ENV, "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: setsid is async-signal-safe; the job outlives this command.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let failed = |e| Error::Other(format!("start a background build: {e}"));
    let mut child = c.spawn().map_err(failed)?;
    let pid = child.id();
    // its record first, for a command that looks before it wrote one
    if let Some(started) = crate::worker::starttime(pid) {
        let _ = std::fs::create_dir_all(dir());
        record(&file_of(pid), &Job::of(&spec, pid, started), false);
    }
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(spec.to_string().as_bytes())
            .map_err(failed)?;
    }
    Ok(pid)
}

/// The background process: the job on stdin, to its end. Its exit code.
#[must_use]
pub fn run() -> i32 {
    crate::interrupt::install(); // a stop as it starts is one, too
    let mut spec = String::new();
    if std::io::stdin().read_to_string(&mut spec).is_err() {
        return 1;
    }
    match finish(&spec) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn finish(spec: &str) -> Result<()> {
    let v: Json = serde_json::from_str(spec).map_err(|e| Error::Other(e.to_string()))?;
    let pid = std::process::id();
    let job = Job::of(&v, pid, crate::worker::starttime(pid).unwrap_or(0));
    let db = Db::of_idb(job.idb.clone());
    let opts = Opts {
        timeout: 0.0,
        open_timeout: v["open_timeout"].as_f64().unwrap_or(0.0),
        idle: v["idle"].as_u64().unwrap_or(1800),
        max: 0,
        spawn_wait: Duration::from_secs_f64(v["spawn_wait"].as_f64().unwrap_or(120.0)),
        close_wait: None,
        nexus: PathBuf::from(v["nexus"].as_str().unwrap_or_default()),
        quiet: true,
        verbose: 0,
        alias: None,
        load: Vec::new(),
    };
    crate::session::set_origin(&job.argv);
    let file = file_of(job.pid);
    std::fs::create_dir_all(dir()).map_err(|e| Error::Other(e.to_string()))?;
    record(&file, &job, false);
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
                false,
            );
        }));
        if cmd != "recover" {
            return s.call(&cmd, v["args"].clone(), Some(0.0)).map(|_| ());
        }
        s.passes(v["args"].clone(), None)?;
        if !db.idb.is_file() {
            s.save()?; // `rda open`'s, stopped before its first save
        }
        crate::cmds::open::write_map(&s)
    });
    if matches!(r, Err(Error::Interrupted)) {
        record(&file, &job, true); // for who waits for it (`passes_stopped`)
    } else {
        let _ = std::fs::remove_file(&file);
    }
    r
}

fn file_of(pid: u32) -> PathBuf {
    dir().join(format!("{pid}.json"))
}

/// The recovery passes of `idb` that went on in the background were
/// stopped by a signal (`stop`) since `then`, not done.
#[must_use]
pub fn passes_stopped(idb: &Path, then: SystemTime) -> bool {
    let key = nexus::idb_key(idb);
    let stopped = |p: PathBuf| {
        let at = p.metadata().and_then(|m| m.modified()).ok()?;
        let v: Json = serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok()?;
        let ours = nexus::idb_key(Path::new(v["idb"].as_str()?)) == key;
        Some(at >= then && ours && v["stopped"] == true && v["cmd"] == "recover")
    };
    std::fs::read_dir(dir()).is_ok_and(|rd| rd.flatten().any(|e| stopped(e.path()) == Some(true)))
}

/// How long a stopped build's record stays, for who waited for it.
const TOLD: Duration = Duration::from_secs(60);

fn record(file: &Path, j: &Job, stopped: bool) {
    let v = json!({"pid": j.pid, "started": j.started, "idb": j.idb, "database": j.database, "cmd": j.cmd, "asked": j.asked, "argv": j.argv, "progress": j.progress, "stopped": stopped});
    let tmp = file.with_extension(format!("{}.tmp", std::process::id())); // the job's, and who started it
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
            let new = || {
                let at = e.metadata().and_then(|m| m.modified()).ok()?;
                Some(at.elapsed().is_ok_and(|t| t < TOLD))
            };
            if v["stopped"] != true || new() != Some(true) {
                let _ = std::fs::remove_file(&p);
            }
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
            argv: s("argv"),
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

/// Stop the builds going on in `idb`'s IDA process, `cmd`'s alone if one
/// is given (each cancels its operation and releases its lease), waiting
/// up to 5 s for them.
pub fn stop(idb: &Path, cmd: Option<&str>) {
    let mut jobs = of(idb);
    jobs.retain(|j| cmd.is_none_or(|c| c == j.cmd));
    for j in &jobs {
        signal(j.pid, libc::SIGTERM);
    }
    let t0 = std::time::Instant::now();
    while jobs.iter().any(|j| alive(j.pid, j.started)) && t0.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The job's process runs still: `pid`, started when it was, and no
/// zombie (its parent, or a container's first process, may never ask).
fn alive(pid: u32, started: u64) -> bool {
    pid != 0 && crate::worker::starttime(pid) == Some(started) && !crate::worker::zombie(pid)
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
