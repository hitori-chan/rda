//! What an IDA process is doing, seen from outside it: the record rda's
//! package keeps of the call it runs (`python/rda/worker.py`: the client's
//! command line, what it decompiles) and the main thread's CPU time, from
//! `/proc`. A busy process answers nothing until its command ends and a
//! stuck one never does, so this is how a waiting command, `rda status`
//! and `rda close --force` say what it runs, and tell a long decompile
//! (its CPU time grows) from a stuck process (it doesn't).
//!
//! And stopping one: `rda close --force` signals the worker by a pidfd,
//! once its command line shows it is the ida-nexus worker of the record.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value as Json;

use crate::nexus::Instance;
use crate::pkg;

/// Seconds a main thread owing work may use no CPU before it is called
/// stuck (the keeper's `STALL`, `python/rda/keeper.py`).
pub const STALL: f64 = 60.0;

/// The record's halves (`worker.HALF`).
const HALF: usize = 2048;

/// Where a process's record is: `$XDG_CACHE_HOME/rda/workers/PID.json`.
#[must_use]
pub fn path(pid: u32) -> PathBuf {
    pkg::cache_dir().join("workers").join(format!("{pid}.json"))
}

/// The call a process runs, or ran last.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Call {
    pub cmd: String,
    /// The client's command line.
    pub argv: String,
    pub client: Option<u32>,
    /// The client is a build going on in the background (`argv`: the
    /// command that started it).
    pub background: bool,
    pub op: Option<String>,
    /// When it began (seconds since the epoch).
    pub since: f64,
    /// What it does now that may take long (`decompiling F (ADDR)`).
    pub doing: Option<String>,
    pub doing_since: Option<f64>,
}

/// One process's record, as its package last wrote it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Record {
    pub pid: u32,
    /// The process's start, in clock ticks since boot (`/proc/PID/stat`).
    pub started: u64,
    pub idb: String,
    /// The call running.
    pub call: Option<Call>,
    /// The last call, once it ended, and when.
    pub last: Option<Call>,
    pub ended: Option<f64>,
    /// The keeper stopped the process: why, and what it said.
    pub stopped: Option<Stopped>,
    /// The keeper's last sample: when, whether work waited on the main
    /// thread, and when its CPU time last grew.
    pub sampled: Option<f64>,
    pub owed: bool,
    pub moved: Option<f64>,
    /// When the keeper last saw the main thread's CPU time grow.
    pub grew: Option<f64>,
    /// After how long without CPU a main thread owing work is stuck
    /// (`STALL`, or half of `worker.idle` if less).
    pub stall: Option<f64>,
    /// The keeper's last sample said that it exits early (`room.rs`).
    pub leaving: bool,
}

/// Why the keeper stopped its process.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stopped {
    /// `stuck`: its main thread used no CPU with work waiting, for
    /// `stalled` seconds; `damaged_save`: IDA could not open what it saved
    /// as it exited idle, twice.
    pub why: String,
    pub stalled: f64,
    /// IDA's words for the damaged save, and where it went.
    pub summary: Option<String>,
    pub aside: Option<String>,
}

/// The note for the database of a process gone after its idle exit's save
/// failed its check: what IDA said, and that the save before it is back.
#[must_use]
pub fn damaged_exit(r: &Record) -> Option<String> {
    let s = r.stopped.as_ref().filter(|s| s.why == "damaged_save")?;
    Some(format!(
        "the last IDA process on {} saved it twice as it exited idle, in a form IDA can't use ({}); that save is in {}, the one before it is back in place, and what changed since is lost",
        r.idb,
        s.summary.as_deref().unwrap_or("no reason given"),
        s.aside.as_deref().unwrap_or("?")
    ))
}

fn call_of(v: &Json) -> Call {
    let s = |k: &str| v.get(k).and_then(Json::as_str).map(str::to_string);
    let f = |k: &str| v.get(k).and_then(Json::as_f64);
    Call {
        cmd: s("cmd").unwrap_or_default(),
        argv: s("argv").unwrap_or_default(),
        client: v
            .get("client")
            .and_then(Json::as_u64)
            .and_then(|p| u32::try_from(p).ok()),
        background: v.get("background").and_then(Json::as_bool) == Some(true),
        op: s("op"),
        since: f("since").unwrap_or(0.0),
        doing: s("doing"),
        doing_since: f("doing_since"),
    }
}

/// A record's bytes: two halves of JSON padded with spaces. None: not one
/// (a half caught mid-write fails to parse: read again).
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Record> {
    let half = |i: usize| -> Option<Option<Json>> {
        let b = bytes.get(i * HALF..((i + 1) * HALF).min(bytes.len()))?;
        let t = String::from_utf8_lossy(b);
        let t = t.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        if t.is_empty() {
            return Some(None);
        }
        serde_json::from_str::<Json>(t).ok().map(Some)
    };
    let main = half(0)??;
    let watch = half(1).unwrap_or(None);
    let u = |k: &str| main.get(k).and_then(Json::as_u64);
    let mut r = Record {
        pid: u32::try_from(u("pid")?).ok()?,
        started: u("started").unwrap_or(0),
        idb: main
            .get("idb")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string(),
        ended: main.get("ended").and_then(Json::as_f64),
        ..Record::default()
    };
    if main.get("since").is_some() {
        r.call = Some(call_of(&main));
    }
    if let Some(l) = main.get("last").filter(|l| l.is_object()) {
        r.last = Some(call_of(l));
    }
    if let Some(s) = main.get("stopped") {
        let text = |k: &str| s.get(k).and_then(Json::as_str).map(str::to_string);
        r.stopped = Some(Stopped {
            why: text("why").unwrap_or_default(),
            stalled: s.get("stalled").and_then(Json::as_f64).unwrap_or(0.0),
            summary: text("summary"),
            aside: text("aside"),
        });
    }
    if let Some(w) = watch {
        r.sampled = w.get("t").and_then(Json::as_f64);
        r.moved = w.get("moved").and_then(Json::as_f64);
        r.grew = w.get("grew").and_then(Json::as_f64);
        r.owed = w.get("owed").and_then(Json::as_bool).unwrap_or(false);
        r.stall = w.get("stall").and_then(Json::as_f64);
        r.leaving = w.get("leaving").and_then(Json::as_bool).unwrap_or(false);
    }
    Some(r)
}

/// The record at `p`, read again if caught mid-write.
fn read_at(p: &Path) -> Option<Record> {
    for _ in 0..5 {
        let bytes = std::fs::read(p).ok()?;
        if let Some(r) = parse(&bytes) {
            return Some(r);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    None
}

/// The record of the live process `pid` (None: none, or another process's
/// with that pid once).
#[must_use]
pub fn read(pid: u32) -> Option<Record> {
    let r = read_at(&path(pid))?;
    (r.pid == pid && starttime(pid) == Some(r.started)).then_some(r)
}

/// `/proc/PID/stat`'s fields after the command name (the 3rd field is
/// the first).
fn stat(path: &str) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(path).ok()?;
    let (_, rest) = text.rsplit_once(')')?;
    Some(rest.split_whitespace().map(str::to_string).collect())
}

/// When `pid` started, in clock ticks since boot.
#[must_use]
pub fn starttime(pid: u32) -> Option<u64> {
    stat(&format!("/proc/{pid}/stat"))?.get(19)?.parse().ok()
}

/// `pid` ended, and its parent has yet to ask how.
#[must_use]
pub fn zombie(pid: u32) -> bool {
    stat(&format!("/proc/{pid}/stat")).is_some_and(|f| f.first().is_some_and(|s| s == "Z"))
}

/// The CPU time of `pid`'s main thread, in clock ticks.
#[must_use]
pub fn main_cpu(pid: u32) -> Option<u64> {
    let f = stat(&format!("/proc/{pid}/task/{pid}/stat"))?;
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

/// Whether a process goes on with work it can't be asked about: opening
/// a database as it starts, saving one as it exits. A swapping machine
/// makes either take minutes with little CPU time, so its main thread's
/// disk waits and page faults count too, and what the process reads and
/// writes.
pub struct Moving {
    pid: u32,
    seen: Option<[u64; 3]>,
    at: Instant,
}

impl Moving {
    #[must_use]
    pub fn new(pid: u32) -> Moving {
        Moving {
            pid,
            seen: None,
            at: Instant::now(),
        }
    }

    /// How long it has shown no work, as watched: call it often.
    pub fn still(&mut self) -> Duration {
        let main = stat(&format!("/proc/{0}/task/{0}/stat", self.pid));
        let field = |i: usize| -> u64 {
            main.as_ref()
                .and_then(|f| f.get(i)?.parse().ok())
                .unwrap_or(0)
        };
        let now = [
            field(11) + field(12), // CPU time
            field(9),              // page faults read from disk
            disk_bytes(self.pid),
        ];
        let waits = main
            .as_ref()
            .is_some_and(|f| f.first().is_some_and(|s| s == "D"));
        if waits || self.seen != Some(now) {
            self.seen = Some(now);
            self.at = Instant::now();
        }
        self.at.elapsed()
    }
}

/// What `pid` has read from and written to disk.
fn disk_bytes(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/io")).map_or(0, |t| {
        t.lines()
            .filter_map(|l| {
                l.strip_prefix("read_bytes:")
                    .or_else(|| l.strip_prefix("write_bytes:"))
            })
            .filter_map(|n| n.trim().parse::<u64>().ok())
            .sum()
    })
}

/// Seconds since the epoch.
#[must_use]
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// A span of time as a person says it: `40 s`, `3 min 2 s`, `4 h 10 min`.
#[must_use]
pub fn span(secs: f64) -> String {
    let s = secs.max(0.0).round() as u64;
    match s {
        0..60 => format!("{s} s"),
        60..3600 if s.is_multiple_of(60) => format!("{} min", s / 60),
        60..3600 => format!("{} min {} s", s / 60, s % 60),
        _ if (s % 3600) / 60 == 0 => format!("{} h", s / 3600),
        _ => format!("{} h {} min", s / 3600, (s % 3600) / 60),
    }
}

/// What a process does, as seen now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle,
    Busy,
    /// Work waits on its main thread, which uses no CPU.
    Stuck,
}

impl State {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            State::Idle => "idle",
            State::Busy => "busy",
            State::Stuck => "stuck",
        }
    }
}

impl Record {
    /// How long the main thread has used no CPU with work waiting on it,
    /// as the keeper saw by its last sample (one older than 30 s is no
    /// sample: the keeper isn't running), and since this call began.
    #[must_use]
    pub fn stalled(&self, now: f64) -> Option<f64> {
        let (t, moved) = (self.sampled?, self.moved?);
        let from = self.call.as_ref().map_or(moved, |c| c.since.max(moved));
        (self.owed && now - t < 30.0 && t >= from).then_some(t - from)
    }

    /// After how long without CPU it is stuck.
    #[must_use]
    pub fn stall(&self) -> f64 {
        self.stall.unwrap_or(STALL)
    }

    #[must_use]
    pub fn state(&self, now: f64) -> State {
        match self.stalled(now) {
            Some(s) if s >= self.stall() => State::Stuck,
            _ if self.call.is_some() => State::Busy,
            _ => State::Idle,
        }
    }

    /// Asked to exit early at `asked` (`keeper_leave`), it stays: a call
    /// came since, or its keeper, sampled since, says another client holds
    /// the database.
    #[must_use]
    pub fn stays(&self, asked: f64) -> bool {
        let last = self.last.as_ref().map(|c| c.cmd.as_str());
        self.call.is_some()
            || last != Some("keeper_leave")
            || self.sampled.is_some_and(|t| t > asked) && !self.leaving
    }

    /// When it entered its state: the call's start, else the last's end.
    #[must_use]
    pub fn since(&self) -> Option<f64> {
        self.call.as_ref().map(|c| c.since).or(self.ended)
    }
}

impl Call {
    /// The client's command line on one line (`\n` for a newline), else
    /// the command's name.
    #[must_use]
    pub fn line(&self) -> String {
        if self.argv.is_empty() {
            self.cmd.replace('_', " ")
        } else {
            self.argv.replace('\n', "\\n")
        }
    }

    /// `` `rda -d X dec F` (pid 123) ``, a long command line cut; a
    /// background build's `` `rda find c X` (pid 123, going on in the
    /// background) ``.
    #[must_use]
    pub fn who(&self) -> String {
        let line = self.line();
        let line = if line.chars().count() > 100 {
            format!("{}…", line.chars().take(99).collect::<String>())
        } else {
            line
        };
        let bg = if self.background {
            "going on in the background"
        } else {
            ""
        };
        match (self.client, bg) {
            (Some(p), "") => format!("`{line}` (pid {p})"),
            (Some(p), bg) => format!("`{line}` (pid {p}, {bg})"),
            (None, "") => format!("`{line}`"),
            (None, bg) => format!("`{line}` ({bg})"),
        }
    }
}

/// What a waiting client saw of the main thread's CPU time itself:
/// seconds it saw no growth (from its first look; None: too soon to
/// say), and seconds since it saw growth (None: it saw none).
#[derive(Debug, Clone, Copy, Default)]
pub struct Seen {
    pub idle: Option<f64>,
    pub grew: Option<f64>,
}

impl Record {
    /// Seconds the main thread has used no CPU with work waiting, by the
    /// keeper's sample or the client's own watch, whichever saw longer.
    #[must_use]
    pub fn stalled_seen(&self, now: f64, seen: Seen) -> Option<f64> {
        self.stalled(now)
            .into_iter()
            .chain(seen.idle)
            .reduce(f64::max)
    }

    /// Its CPU time grew lately (the keeper saw it in its last two looks,
    /// or the client in the last 5 s).
    #[must_use]
    pub fn working(&self, now: f64, seen: Seen) -> bool {
        let keeper = self
            .grew
            .zip(self.sampled)
            .is_some_and(|(g, t)| now - t < 30.0 && t - g < 10.0);
        keeper || seen.grew.is_some_and(|g| g < 5.0)
    }
}

/// `; its main thread has used no CPU for 3 min: it is stuck`, `; it is
/// using CPU`, or nothing (too soon to say).
#[must_use]
pub fn cpu_note(stalled: Option<f64>, stall: f64, working: bool) -> String {
    match stalled {
        Some(t) if t >= stall => format!(
            "; its main thread has used no CPU for {}: it is stuck",
            span(t)
        ),
        _ if working => "; it is using CPU".into(),
        _ => String::new(),
    }
}

/// One line on what `r`'s process is doing for a message: `` running
/// `rda dec F` (pid 12) for 3 min 2 s, decompiling F (ADDR); its main
/// thread has used no CPU for 3 min: it is stuck ``, or `` …; it is using
/// CPU `` (`seen`: what the waiting client saw itself).
#[must_use]
pub fn describe(r: &Record, now: f64, seen: Seen) -> String {
    let mut s = match &r.call {
        Some(c) => {
            let mut s = format!("running {} for {}", c.who(), span(now - c.since));
            if let Some(d) = &c.doing {
                s.push_str(&format!(", {d}"));
                if let Some(t) = c.doing_since
                    && now - t >= 2.0
                {
                    s.push_str(&format!(" for {}", span(now - t)));
                }
            }
            s
        }
        None => match &r.last {
            Some(l) => format!(
                "between calls (the last, {}, ended {} ago)",
                l.who(),
                span(now - r.ended.unwrap_or(now))
            ),
            None => "between calls".into(),
        },
    };
    s.push_str(&cpu_note(
        r.stalled_seen(now, seen),
        r.stall(),
        r.working(now, seen),
    ));
    s
}

/// Records of processes gone (or of another process once with their
/// pid): deleted, but for one the keeper stopped, which the next command
/// on its database reports (`take_gone`).
pub fn prune() {
    let Ok(rd) = std::fs::read_dir(pkg::cache_dir().join("workers")) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Some(pid) = p
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let rec = read_at(&p);
        let live = rec
            .as_ref()
            .is_some_and(|r| starttime(pid) == Some(r.started));
        if !live && rec.is_none_or(|r| r.stopped.is_none() && r.call.is_none()) {
            let _ = std::fs::remove_file(&p);
        }
    }
}

/// The record of a process on `idb` that is gone in a call (the keeper
/// stopped it, or something killed it: out of memory), deleted as it is
/// read: what the next command on `idb` says.
#[must_use]
pub fn take_gone(idb: &Path) -> Option<Record> {
    let rd = std::fs::read_dir(pkg::cache_dir().join("workers")).ok()?;
    let canon = std::fs::canonicalize(idb).unwrap_or_else(|_| idb.to_path_buf());
    for e in rd.flatten() {
        let p = e.path();
        let Some(r) = read_at(&p) else { continue };
        let same = std::fs::canonicalize(&r.idb).unwrap_or_else(|_| PathBuf::from(&r.idb)) == canon;
        if !same || starttime(r.pid) == Some(r.started) {
            continue;
        }
        let _ = std::fs::remove_file(&p);
        if r.stopped.is_some() || r.call.is_some() {
            return Some(r);
        }
    }
    None
}

/// How a process gone in a call ended, for the next command's note:
/// `` was stopped by rda: stuck for 30 min running `rda dec F` (pid 12),
/// decompiling F ``, or `` died without saving, running … ``.
#[must_use]
pub fn how_it_ended(r: &Record) -> String {
    let what = r.call.as_ref().map_or_else(String::new, |c| {
        let mut s = format!(", running {}", c.who());
        if let Some(d) = &c.doing {
            s.push_str(&format!(", {d}"));
        }
        s
    });
    match &r.stopped {
        Some(s) if s.why == "stuck" => format!(
            "was stopped by rda without saving: its main thread had used no CPU for {} with work waiting{what}",
            span(s.stalled)
        ),
        _ => format!("died without saving{what}"),
    }
}

/// Delete `pid`'s record (its process is gone).
pub fn forget(pid: u32) {
    let _ = std::fs::remove_file(path(pid));
}

/// An open pidfd on `inst`'s process, once its command line shows it is
/// the ida-nexus worker the record names (`ida-nexus worker … --managed
/// --record-suffix SUFFIX`): a pid reused since can't be signalled.
pub fn pidfd(inst: &Instance) -> std::io::Result<OwnedFd> {
    let pid = libc::pid_t::try_from(inst.pid)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| std::io::Error::other("no such pid"))?;
    // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the fd was just opened and is ours alone.
    let fd = unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).map_err(std::io::Error::other)?) };
    let argv = argv(pid)?;
    let suffix = inst.record_id.rsplit_once('-').map_or("", |(_, s)| s);
    let is_worker = argv.iter().any(|w| w.ends_with("ida-nexus"))
        && argv.iter().any(|w| w == "worker")
        && argv.iter().any(|w| w == "--managed")
        && argv
            .windows(2)
            .any(|w| w[0] == "--record-suffix" && w[1] == suffix);
    if !is_worker {
        return Err(std::io::Error::other(format!(
            "pid {pid} is not the ida-nexus worker its record names"
        )));
    }
    Ok(fd)
}

/// A process's command line.
fn argv(pid: libc::pid_t) -> std::io::Result<Vec<String>> {
    Ok(std::fs::read(format!("/proc/{pid}/cmdline"))?
        .split(|&b| b == 0)
        .map(|w| String::from_utf8_lossy(w).into_owned())
        .collect())
}

/// The worker was started with each of IDA's `switches`.
#[must_use]
pub fn started_with(inst: &Instance, switches: &[String]) -> bool {
    libc::pid_t::try_from(inst.pid)
        .ok()
        .and_then(|p| argv(p).ok())
        .is_some_and(|a| switches.iter().all(|s| a.contains(s)))
}

/// Send `sig` through a pidfd.
pub fn send(fd: &OwnedFd, sig: libc::c_int) -> std::io::Result<()> {
    // SAFETY: pidfd_send_signal on our pidfd, with no siginfo.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            sig,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Wait up to `t` for the pidfd's process to exit: true once it has.
#[must_use]
pub fn exited(fd: &OwnedFd, t: Duration) -> bool {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = libc::c_int::try_from(t.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: one pollfd of ours, for the call's length.
    unsafe { libc::poll(&raw mut p, 1, ms) > 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn halves(a: &str, b: &str) -> Vec<u8> {
        let mut v = format!("{a:<HALF$}").into_bytes();
        v.extend(format!("{b:<HALF$}").into_bytes());
        v
    }

    #[test]
    fn spans_read_as_said() {
        assert_eq!(span(0.4), "0 s");
        assert_eq!(span(42.0), "42 s");
        assert_eq!(span(120.0), "2 min");
        assert_eq!(span(182.0), "3 min 2 s");
        assert_eq!(span(3600.0), "1 h");
        assert_eq!(span(4.0 * 3600.0 + 610.0), "4 h 10 min");
    }

    #[test]
    fn a_record_parses_and_a_torn_one_does_not() {
        let main = r#"{"pid":7,"started":99,"idb":"/x.i64","cmd":"dec","argv":"rda dec f","client":12,"op":"rda-op-1","since":1000.0,"doing":"decompiling f (1000)","doing_since":1010.0}"#;
        let watch = r#"{"t":1300.0,"cpu":5,"moved":1100.0,"owed":true}"#;
        let r = parse(&halves(main, watch)).unwrap();
        assert_eq!(r.pid, 7);
        assert_eq!(r.started, 99);
        let c = r.call.as_ref().unwrap();
        assert_eq!(c.who(), "`rda dec f` (pid 12)");
        assert_eq!(c.op.as_deref(), Some("rda-op-1"));
        assert_eq!(r.stalled(1310.0), Some(200.0)); // what the keeper saw by its sample
        assert_eq!(r.state(1310.0), State::Stuck);
        assert_eq!(
            describe(&r, 1310.0, Seen::default()),
            "running `rda dec f` (pid 12) for 5 min 10 s, decompiling f (1000) for 5 min; its main thread has used no CPU for 3 min 20 s: it is stuck"
        );
        // idle before the call began is no stall of the call
        let next = main.replace("\"since\":1000.0", "\"since\":1305.0");
        assert_eq!(parse(&halves(&next, watch)).unwrap().stalled(1310.0), None);
        // a sample the keeper wrote long ago says nothing now
        assert_eq!(r.stalled(1400.0), None);
        assert_eq!(r.state(1400.0), State::Busy);
        let torn = halves(&main[..40], watch);
        assert!(parse(&torn).is_none());
    }

    #[test]
    fn idle_and_working_say_so() {
        let main = r#"{"pid":7,"started":99,"idb":"/x.i64","ended":1000.0,"last":{"cmd":"dec","argv":"rda dec f","client":12}}"#;
        let r = parse(&halves(main, "")).unwrap();
        assert_eq!(r.state(1060.0), State::Idle);
        assert_eq!(r.since(), Some(1000.0));
        assert_eq!(
            describe(&r, 1060.0, Seen::default()),
            "between calls (the last, `rda dec f` (pid 12), ended 1 min ago)"
        );
        let busy = r#"{"pid":7,"started":99,"idb":"/x.i64","cmd":"find_c","since":1000.0}"#;
        let watch = r#"{"t":1059.0,"cpu":5,"moved":1058.0,"grew":1058.0,"owed":true}"#;
        let r = parse(&halves(busy, watch)).unwrap();
        assert_eq!(r.state(1060.0), State::Busy);
        assert_eq!(
            describe(&r, 1060.0, Seen::default()),
            "running `find c` for 1 min; it is using CPU"
        );
        let bg = r#"{"pid":7,"started":99,"idb":"/x.i64","cmd":"find_c","argv":"rda find c x","client":13,"background":true,"since":1000.0}"#;
        let r = parse(&halves(bg, watch)).unwrap();
        assert_eq!(
            r.call.unwrap().who(),
            "`rda find c x` (pid 13, going on in the background)"
        );
    }

    #[test]
    fn how_a_process_ended_reads_whole() {
        let idle = r#"{"pid":7,"started":99,"idb":"/x.i64","ended":1000.0}"#;
        let r = parse(&halves(idle, "")).unwrap();
        assert_eq!(how_it_ended(&r), "died without saving");
        let stopped = r#"{"pid":7,"started":99,"idb":"/x.i64","cmd":"dec","argv":"rda dec f","client":12,"since":1000.0,"doing":"decompiling f (1000)","stopped":{"t":3000.0,"why":"stuck","stalled":1800}}"#;
        let r = parse(&halves(stopped, "")).unwrap();
        assert_eq!(
            how_it_ended(&r),
            "was stopped by rda without saving: its main thread had used no CPU for 30 min with work waiting, running `rda dec f` (pid 12), decompiling f (1000)"
        );
        assert_eq!(damaged_exit(&r), None);
        // an idle exit whose save IDA could not use, twice
        let damaged = r#"{"pid":7,"started":99,"idb":"/x.i64","ended":1000.0,"stopped":{"t":3000.0,"why":"damaged_save","stalled":0,"summary":"error 4: Database is empty","aside":"/x.i64.damaged-3000"}}"#;
        let r = parse(&halves(damaged, "")).unwrap();
        assert_eq!(
            damaged_exit(&r).unwrap(),
            "the last IDA process on /x.i64 saved it twice as it exited idle, in a form IDA can't use (error 4: Database is empty); that save is in /x.i64.damaged-3000, the one before it is back in place, and what changed since is lost"
        );
    }

    #[test]
    fn a_process_that_is_no_worker_is_not_signalled() {
        let inst = Instance::for_test(std::process::id(), "1-abcdef");
        let e = pidfd(&inst).unwrap_err();
        assert!(e.to_string().contains("is not the ida-nexus worker"), "{e}");
    }
}
