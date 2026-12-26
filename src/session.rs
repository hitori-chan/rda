//! One database's IDA process, as a command uses it: found through ida-nexus
//! or started, held by a lease for the command's life, called through the
//! in-IDA package. Ctrl-C cancels the running operation.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Value as Json, json};

use crate::error::{Error, Remote, Result};
use crate::nexus::{self, Instance, Lease};
use crate::store::{self, Db};
use crate::{idacheck, interrupt, pkg};

/// How calls behave: limits and what goes to stderr.
#[derive(Debug, Clone)]
pub struct Opts {
    /// IDA's limit for one call, seconds.
    pub timeout: f64,
    /// Opening: analysis and recovery, seconds.
    pub open_timeout: f64,
    /// A managed worker's idle exit, seconds.
    pub idle: u64,
    /// How many IDA processes rda keeps up (`room.rs`); 0: as memory holds.
    pub max: u64,
    /// One that starts and does nothing for this long is stopped.
    pub spawn_wait: Duration,
    /// How long to wait for a process to save and exit (`close
    /// --timeout`); None: as long as it works at it.
    pub close_wait: Option<Duration>,
    pub nexus: PathBuf,
    pub quiet: bool,
    pub verbose: u8,
    /// The workspace's alias for the database, for notes and errors that
    /// give a command.
    pub alias: Option<String>,
    /// IDA's switches for a raw image, when it makes its database (`open
    /// --processor`, `--base`).
    pub load: Vec<String>,
}

/// A reply from the package: the dict `call()` returned, and what the code
/// printed (`py`).
#[derive(Debug)]
pub struct Reply {
    pub value: Json,
    pub stdout: String,
    pub stderr: String,
    /// Why the rows aren't all there: the command ran out of its time.
    pub cut: Option<Error>,
}

pub struct Session {
    pub inst: Instance,
    pub db: Db,
    lease: Option<Lease>,
    root: PathBuf,
    pub opts: Opts,
    /// This command started the IDA process (a new database: analysis runs).
    pub spawned: bool,
    /// The notes printed: each once per command.
    noted: std::cell::RefCell<std::collections::HashSet<String>>,
    /// What runs now, for the progress line.
    beat: std::cell::RefCell<Option<Beat>>,
    /// What a failed slice printed (`rda py` before it raised): shown with
    /// the error.
    spilled: std::cell::RefCell<(String, String)>,
    /// What a search out of its time gives (a list command says).
    pub so_far: std::cell::Cell<SoFar>,
    /// Told each slice's progress (a background build records it).
    pub on_progress: Option<ProgressHook>,
    /// A call gives up on its turn at `--timeout` even when the IDA
    /// process keeps no record (`Watcher::strict`).
    strict: bool,
    /// Its database stays when the command goes: what SIGTERM stops can go
    /// on in the background (`leave_behind`). Not one made for the command,
    /// or thrown away when it stops.
    pub stays: bool,
    /// When the command's work here began (`await_passes`).
    began: std::cell::Cell<SystemTime>,
    /// Where the recovery passes are, for a background process to go on
    /// from (`recover`'s arguments).
    at: std::cell::RefCell<Json>,
    /// The passes a signal stopped: as asked, and `at`.
    left: std::cell::RefCell<Option<(Json, Json)>>,
}

/// What a session tells of each slice's progress.
pub type ProgressHook = Box<dyn Fn(&str)>;

/// A long operation's progress on stderr: on a terminal one line, rewritten
/// from the first second; in a pipe or a log, for what takes minutes by
/// design (`Beat::log`: an open, an export, a diff's matching, the C of
/// many functions), a line every 30 s once it passes 30 s, so it shows it
/// is alive. Other commands print none in a pipe: what
/// reads it sees the answer whole (an agent's shell), and a command out of
/// time says how far it got.
struct Beat {
    label: String,
    progress: String,
    t0: Instant,
    last: Instant,
    shown: bool,
    /// A line every 30 s in a pipe too: an operation that takes minutes
    /// by design (opening), whose log someone may watch.
    log: bool,
}

const BEAT_LOG: Duration = Duration::from_secs(30);

/// The package's commands that change the database: run with ida-nexus's
/// `flush_database`, so a killed client loses nothing.
pub const WRITES: &[&str] = &[
    "sym_rename",
    "sym_rm",
    "sym_copy",
    "fn_create",
    "fn_rm",
    "type_create",
    "type_rm",
    "type_field",
    "type_apply",
    "lvar_rename",
    "lvar_retype",
    "lvar_cmt",
    "cmt_set",
    "cmt_rm",
    "tag_add",
    "tag_rm",
    "patch_bytes",
    "patch_nop",
    "patch_asm",
    "patch_rm",
    "undo",
];

/// The reads that give the rows they have when their time is up (asked
/// with `so_far`), and how long that may take, in seconds.
const SO_FAR: &[&str] = &["find_c"];
const SO_FAR_TIME: f64 = 20.0;

/// Which of them the command can print.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SoFar {
    /// None: a count of some would be a wrong answer.
    #[default]
    No,
    /// As many as it asked for.
    Asked,
    /// All at once: the search goes on, so a next page would be another
    /// list's.
    All,
}

/// A command out of its time: how far it got, and what running it again
/// does.
fn out_of_time(cmd: &str, limit: f64, progress: Option<&str>) -> Error {
    let what = cmd.replace('_', " ");
    let (msg, hint) = match progress {
        Some(p) => (
            format!("{what} stopped after {limit:.0} s, {p}"),
            "what it did is kept in this IDA process: the same command goes on from there; --timeout SECS gives it longer (0: no limit)",
        ),
        None => (
            format!("IDA stopped {what} after {limit:.0} s"),
            "pass --timeout SECS (0: no limit), or narrow the request",
        ),
    };
    Error::Remote(Remote {
        code: "timeout".into(),
        msg,
        hint: Some(hint.into()),
        address: None,
    })
}

/// `left` seconds more, by an early and rough rate, are far past what is
/// left of `limit` after `spent` (0: no limit).
fn past_time(left: f64, limit: f64, spent: f64) -> bool {
    limit > 0.0 && left > 4.0 * (limit - spent)
}

/// A command that can't end in its time, said once its rate shows it
/// (`find c` over a kernelcache: hours), not when the time is up.
fn too_long(cmd: &str, left: f64, limit: f64, why: Option<&str>) -> Error {
    let what = cmd.replace('_', " ");
    let mut hint = String::new();
    if let Some(w) = why {
        hint.push_str(w);
        hint.push_str("; ");
    }
    hint.push_str("--timeout SECS gives it longer (0: none), and what it did is kept");
    Error::Remote(Remote {
        code: "timeout".into(),
        msg: format!(
            "{what} would take {} more at its rate so far, past its {limit:.0} s",
            about(left)
        ),
        hint: Some(hint),
        address: None,
    })
}

/// A time to wait, as a person says it: `about 40 s`, `about 6 min`,
/// `about 3 h`.
fn about(secs: f64) -> String {
    if secs < 90.0 {
        format!("about {secs:.0} s")
    } else if secs < 5400.0 {
        format!("about {:.0} min", secs / 60.0)
    } else {
        format!("about {:.0} h", secs / 3600.0)
    }
}

/// This command as its IDA process records it (`rda status`, a waiting
/// command's error): `rda` and the words after it; a background build's,
/// the command that started it.
#[must_use]
pub fn origin() -> String {
    ORIGIN
        .get_or_init(|| {
            let mut w = vec!["rda".to_string()];
            w.extend(crate::app::argv().map(|a| shell_word(&a)));
            w.join(" ")
        })
        .clone()
}

static ORIGIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static BACKGROUND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A background build's `origin`: the command that started it.
pub fn set_origin(argv: &str) {
    let _ = ORIGIN.set(argv.to_string());
    BACKGROUND.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// How long past its time a call may run before rda gives up on it: what
/// IDA does after the deadline (Hex-Rays stops at the next check, the
/// reply is made) takes seconds.
const GRACE: f64 = 30.0;

/// What a command waiting for its turn is behind.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Ahead {
    /// Another command's call, or what IDA does after one.
    Other,
    /// What IDA does after this command's own last call: the analysis a
    /// kernelcache's `kc_load` queues runs between `open`'s calls.
    Own,
}

/// What `rec`'s process runs ahead of a call from the client `me`.
fn ahead(rec: Option<&crate::worker::Record>, me: u32) -> Ahead {
    match rec {
        Some(r) if r.call.is_none() && r.last.as_ref().and_then(|l| l.client) == Some(me) => {
            Ahead::Own
        }
        _ => Ahead::Other,
    }
}

/// How long a call waits for its turn (None: as long as it takes).
/// Behind another command, `queue` (`--timeout`), and `more` on top;
/// behind IDA's work on this command's own last call, the call's own time
/// (`limit`: `timeout.open` for `open`'s) when that is longer.
fn turn_wait(ahead: Ahead, queue: Option<f64>, limit: Option<f64>, more: f64) -> Option<f64> {
    match ahead {
        Ahead::Other => queue.map(|q| q + more),
        Ahead::Own => Some(queue?.max(limit.filter(|&l| l > 0.0)?)),
    }
}

/// Watching the IDA process a command waits for (`worker.rs`): what it
/// runs, its main thread's CPU time. After 3 s a note says what it runs;
/// the wait ends with an error once the command's turn hasn't come in
/// time (`turn_wait`), its call has run `limit` + 30 s (IDA didn't stop it
/// at its time), or the process is stuck (work waits on its main thread,
/// which uses no CPU).
struct Watcher {
    pid: u32,
    idb: PathBuf,
    /// The database as `-d` names it, for the tips.
    db_arg: String,
    op: Option<String>,
    queue: Option<f64>,
    limit: Option<f64>,
    quiet: bool,
    t0: Instant,
    last: Option<Instant>,
    cpu: Option<u64>,
    /// When the main thread's CPU time last grew, as watched.
    moved: Option<Instant>,
    /// When this command's call began to run.
    running: Option<Instant>,
    told: bool,
    /// Give up on the turn at `queue` even when the process keeps no
    /// record, which can't tell a call waiting from one running
    /// (`close --force`'s usual close).
    strict: bool,
}

impl Watcher {
    fn new(
        inst: &Instance,
        idb: &std::path::Path,
        alias: Option<&str>,
        op: Option<&str>,
        queue: Option<f64>,
        limit: Option<f64>,
        quiet: bool,
    ) -> Watcher {
        Watcher {
            pid: inst.pid,
            idb: idb.to_path_buf(),
            db_arg: shell_word(&alias.map_or_else(|| idb.display().to_string(), str::to_string)),
            op: op.map(str::to_string),
            queue: queue.filter(|&q| q > 0.0),
            limit,
            quiet,
            t0: Instant::now(),
            last: None,
            cpu: None,
            moved: None,
            running: None,
            told: false,
            strict: false,
        }
    }

    /// Checked every quarter second at most: the error to end the wait
    /// with.
    fn check(&mut self) -> Option<Error> {
        if self
            .last
            .is_some_and(|l| l.elapsed() < Duration::from_millis(250))
        {
            return None;
        }
        self.last = Some(Instant::now());
        let waited = self.t0.elapsed().as_secs_f64();
        let cpu = crate::worker::main_cpu(self.pid);
        if cpu.is_some() && cpu != self.cpu {
            if self.cpu.is_some() {
                self.moved = Some(Instant::now());
            }
            self.cpu = cpu;
        }
        // what this command saw itself: `moved` is when it saw the CPU time grow
        let seen = crate::worker::Seen {
            idle: match self.moved {
                Some(m) => Some(m.elapsed().as_secs_f64()),
                None if waited >= 5.0 && self.cpu.is_some() => Some(waited),
                None => None,
            },
            grew: self.moved.map(|m| m.elapsed().as_secs_f64()),
        };
        let rec = crate::worker::read(self.pid);
        let now = crate::worker::now();
        let ours = match (&rec, &self.op) {
            (Some(r), Some(op)) => {
                r.call.as_ref().and_then(|c| c.op.as_deref()) == Some(op.as_str())
            }
            _ => false,
        };
        if ours && self.running.is_none() {
            self.running = Some(Instant::now());
        }
        let (stalled, stall) = match &rec {
            Some(r) => (r.stalled_seen(now, seen), r.stall()),
            None => (seen.idle, crate::worker::STALL),
        };
        let what = || match &rec {
            Some(r) => crate::worker::describe(r, now, seen),
            None => format!(
                "running another command{}",
                crate::worker::cpu_note(stalled, stall, seen.grew.is_some_and(|g| g < 5.0))
            ),
        };
        let stalled = stalled.unwrap_or(0.0);
        if stalled >= stall {
            return Some(self.stuck(&format!("the IDA process (pid {}) is {}", self.pid, what())));
        }
        if !ours {
            let behind = ahead(rec.as_ref(), std::process::id());
            // what IDA does after this command's own call: its analysis, as
            // a rule; no other command's
            let own = || {
                let cpu = rec.as_ref().map_or_else(String::new, |r| {
                    crate::worker::cpu_note(
                        r.stalled_seen(now, seen),
                        r.stall(),
                        r.working(now, seen),
                    )
                });
                format!("after this command's last call{cpu}")
            };
            if !self.told && waited >= 3.0 {
                self.told = true;
                note(
                    self.quiet,
                    &match behind {
                        Ahead::Own => format!("waiting for the IDA process: it is busy {}", own()),
                        Ahead::Other => format!("waiting for the IDA process: it is {}", what()),
                    },
                );
            }
            // with no record it can't be told whether this call waits or
            // runs; a lease's wait is no call
            let more = if rec.is_some() || self.op.is_none() || self.strict {
                0.0
            } else {
                self.limit.unwrap_or(0.0) + GRACE
            };
            if let Some(t) = turn_wait(behind, self.queue, self.limit, more)
                && waited >= t
            {
                return Some(match behind {
                    Ahead::Own => Error::Busy {
                        msg: format!(
                            "the IDA process (pid {}) was busy for {} {}",
                            self.pid,
                            crate::worker::span(t),
                            own()
                        ),
                        tips: vec![
                            "wait longer: --timeout SECS (0: as long as it takes); `rda status` shows the process".into(),
                        ],
                    },
                    Ahead::Other => Error::Busy {
                        msg: format!(
                            "the IDA process (pid {}) was busy for {} {} another command: it is {}",
                            self.pid,
                            crate::worker::span(t),
                            if rec.as_ref().is_some_and(|r| r.call.is_none()) {
                                "after"
                            } else {
                                "with"
                            },
                            what()
                        ),
                        tips: vec![
                            "run this one when that ends, or wait longer (--timeout SECS; 0: as long as it takes); `rda status` shows what it runs".into(),
                            format!("`rda -d {} close --force` stops it now", self.db_arg),
                        ],
                    },
                });
            }
        } else if let (Some(l), Some(r)) = (self.limit, self.running)
            && r.elapsed().as_secs_f64() >= l + GRACE
        {
            return Some(self.stuck(&format!(
                "the IDA process (pid {}) didn't stop this command at its time ({}): it is {}",
                self.pid,
                crate::worker::span(l),
                what()
            )));
        }
        None
    }

    fn stuck(&self, msg: &str) -> Error {
        let saved = std::fs::metadata(&self.idb)
            .and_then(|m| m.modified())
            .map_or_else(
                |_| "its last save".into(),
                |t| format!("its last save, {}", crate::render::local_time(t)),
            );
        Error::Busy {
            msg: msg.to_string(),
            tips: vec![format!(
                "`rda -d {} close --force` stops it: the database goes back to {saved}, and what IDA did since is set aside",
                self.db_arg
            )],
        }
    }
}

/// Writes `text` to stderr. A reader that is gone (`2>&1 | head`) doesn't
/// stop the command, as `eprint!` would.
pub fn say(text: &str) {
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// A terminal obeys `c` rather than show it: a control character (C0, DEL,
/// C1), or one that has the text after it read from right to left.
#[must_use]
pub fn obeyed(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `c` as rda prints one that is `obeyed`: `\x1b`, `\u202e`.
pub fn push_obeyed(out: &mut String, c: char) {
    use std::fmt::Write as _;
    let n = u32::from(c);
    let _ = if n < 0x100 {
        write!(out, "\\x{n:02x}")
    } else {
        write!(out, "\\u{n:04x}")
    };
}

/// `text` without what a terminal obeys: a message may hold a name of the
/// binary's, and its escape sequences print as `\x1b`.
#[must_use]
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if obeyed(c) && !matches!(c, '\n' | '\t') {
            push_obeyed(&mut out, c);
        } else {
            out.push(c);
        }
    }
    out
}

/// A message as `printable` has it, its further lines indented when one of
/// them starts flush, or as a tip: a file's name with a line break in it
/// starts no line that reads as rda's, and a caret stays under what it
/// points to.
#[must_use]
pub fn message(text: &str) -> String {
    let text = printable(text);
    let mut lines = text.split('\n');
    let mut out = lines.next().unwrap_or_default().to_owned();
    let flush = |l: &str| !l.is_empty() && !l.starts_with(' ') || l.starts_with("  tip:");
    let indent = if lines.clone().any(flush) { "  " } else { "" };
    for line in lines {
        out.push('\n');
        if !line.is_empty() {
            out.push_str(indent);
        }
        out.push_str(line);
    }
    out
}

/// stderr lines are `[rda] …`.
pub fn note(quiet: bool, msg: &str) {
    if !quiet {
        say(&format!("[rda] {}\n", message(msg)));
    }
}

thread_local! {
    static AFTER: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A note that belongs after the answer (the line saying a list was cut):
/// printed once stdout has the answer, by `notes_after`; -q keeps it.
pub fn note_after(msg: &str) {
    AFTER.with(|a| a.borrow_mut().push(msg.to_string()));
}

/// The notes `note_after` kept, now.
pub fn notes_after() {
    for m in AFTER.with(std::cell::RefCell::take) {
        note(false, &m);
    }
}

/// A word as a shell reads it back: bare when plain, else in '…'.
#[must_use]
pub fn shell_word(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._+-:@%,=".contains(c));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// `rda open` for `db`: by its alias, else by its input (and images).
#[must_use]
pub fn open_command(db: &Db, opts: &Opts) -> String {
    if let Some(a) = &opts.alias {
        return format!("rda open {}", shell_word(a));
    }
    let mut c = format!("rda open {}", shell_word(&db.input.display().to_string()));
    if let Some(cache) = &db.cache {
        for i in &cache.images {
            c.push_str(&format!(" {} {}", cache.kind.flag(), shell_word(i)));
        }
    }
    c
}

/// How to replay what `rda export --out` last wrote for `db`, into the
/// same database built again or back at an older save. None: no export
/// of it is known.
#[must_use]
pub fn replay(db: &Db, opts: &Opts) -> Option<String> {
    let file = store::last_export(&db.idb)?;
    let when = std::fs::metadata(&file)
        .and_then(|m| m.modified())
        .map_or_default(crate::render::local_time);
    Some(format!(
        "{} replays your last export ({when})",
        batch_command(db, opts, &file)
    ))
}

/// `` `rda -d DB batch FILE --keep-going` `` for `db` (FILE from here when
/// it is under the current directory).
#[must_use]
pub fn batch_command(db: &Db, opts: &Opts, file: &std::path::Path) -> String {
    let shown = std::env::current_dir()
        .ok()
        .and_then(|c| file.strip_prefix(c).ok().map(std::path::Path::to_path_buf))
        .unwrap_or_else(|| file.to_path_buf());
    let target = match &opts.alias {
        Some(a) => a.clone(),
        None if db.has_images() => db.idb.display().to_string(),
        None => db.input.display().to_string(),
    };
    format!(
        "`rda -d {} batch {} --keep-going`",
        shell_word(&target),
        shell_word(&shown.display().to_string())
    )
}

impl Session {
    /// Reach the IDA process holding `db`, starting one if none does. One
    /// it started without the database's root node (`root_lost`: what that
    /// process saves IDA cannot open) is stopped without saving, and another
    /// started.
    pub fn connect(db: &Db, opts: Opts) -> Result<Session> {
        for _ in 0..3 {
            let s = Session::reach(db, opts.clone(), true)?;
            if !s.spawned {
                return Ok(s);
            }
            match s.call_once("status", &json!({}), None) {
                Err(Error::Remote(r)) if r.code == "root_lost" => {
                    if opts.verbose > 0 {
                        note(
                            false,
                            &format!(
                                "IDA (pid {}) opened {} without its root node: stopped without saving",
                                s.inst.pid,
                                db.idb.display()
                            ),
                        );
                    }
                    s.shutdown(false)?;
                    std::thread::sleep(idacheck::AGAIN);
                }
                Err(e) => return Err(e),
                Ok(_) => {
                    // IDA opened the save whole: the one before it is not needed
                    let _ = std::fs::remove_file(store::prev(&db.idb));
                    return Ok(s);
                }
            }
        }
        Err(Error::Ida(format!(
            "IDA opened {} without its root node three times in a row: the saved database lacks it; {}",
            db.idb.display(),
            build_again(db, &opts)
        )))
    }

    /// The IDA process holding `db`, never one started for it: a
    /// background build's (`background.rs`).
    pub fn attach(db: &Db, opts: Opts) -> Result<Session> {
        Session::reach(db, opts, false)
    }

    fn reach(db: &Db, opts: Opts, may_spawn: bool) -> Result<Session> {
        interrupt::install();
        let t0 = Instant::now();
        let mut found = nexus::find(&db.idb)?;
        let mut claim = None; // until its process answers
        if found.is_none() && may_spawn {
            claim = Some(nexus::claim(&db.idb, opts.quiet)?);
            found = nexus::find(&db.idb)?; // another rda's, started meanwhile
        }
        let (inst, spawned) = match (found, &claim) {
            (Some(i), _) => (i, false),
            (None, None) => {
                return Err(Error::Ida(format!("{} is not open", db.idb.display())));
            }
            (None, Some(claim)) => {
                let fresh = !db.exists();
                if fresh {
                    if opts.load.is_empty()
                        && let Some(e) = store::compressed(&db.input)
                    {
                        return Err(Error::Usage(e));
                    }
                    store::prepare(db)?;
                    note(
                        opts.quiet,
                        &format!(
                            "opening {} (new database: IDA analyses it first)",
                            db.input.display()
                        ),
                    );
                }
                let gone = crate::worker::take_gone(&db.idb);
                if let Some(n) = gone.as_ref().and_then(crate::worker::damaged_exit) {
                    let replay = replay(db, &opts).map_or_else(String::new, |r| format!("; {r}"));
                    note(opts.quiet, &format!("{n}{replay}"));
                }
                if let Some(dir) = store::crashed_aside(&db.idb)? {
                    let now = if fresh {
                        "it had no save, so IDA analyses the file again"
                    } else {
                        "reopened from the last save"
                    };
                    note(
                        opts.quiet,
                        &format!(
                            "the last IDA process on {} {}: {now}; what it had not saved is in {}",
                            db.idb.display(),
                            gone.as_ref().map_or_else(
                                || "died without saving".into(),
                                crate::worker::how_it_ended
                            ),
                            dir.display()
                        ),
                    );
                }
                crate::room::make(db, &opts);
                let input = if fresh { &db.source } else { &db.idb };
                // IDA's switches for a new database: resources, and a
                // cache's loader (its base: images are loaded into a copy
                // of it).
                let mut switches: Vec<String> = Vec::new();
                if fresh {
                    switches.push("-R".into());
                    if let Some(c) = &db.cache {
                        switches.push(format!("-T{}", c.loader));
                    }
                    switches.extend_from_slice(&opts.load);
                }
                let since = SystemTime::now();
                let spawn = || {
                    let (wait, quiet) = (opts.spawn_wait, opts.quiet);
                    let r =
                        nexus::spawn(claim, &opts.nexus, input, &db.idb, &switches, wait, quiet);
                    if matches!(r, Err(Error::NotReady(_) | Error::Interrupted)) {
                        // stopped as it read the save: what it unpacked goes
                        store::drop_unpacked(&db.idb, since);
                    }
                    r
                };
                let i = match spawn() {
                    Ok(i) => i,
                    Err(e) => match unopened(e, db, &opts, fresh, since) {
                        Unopened::Other(e) => return Err(e),
                        Unopened::Damaged(c) => {
                            let Some(back) = restore_previous(db, &opts, &c)? else {
                                return Err(damaged(db, &opts, &c));
                            };
                            let i = spawn().map_err(|e| open_failed(e, db, &opts, false, since))?;
                            note(opts.quiet, &back);
                            i
                        }
                    },
                };
                (i, true)
            }
        };
        drop(claim);
        let keepalive = u32::try_from(opts.idle.min(3600)).unwrap_or(3600);
        let mut watcher = Watcher::new(
            &inst,
            &db.idb,
            opts.alias.as_deref(),
            None,
            Some(opts.timeout),
            None,
            opts.quiet,
        );
        let lease = match Lease::open(&inst, keepalive, &mut || watcher.check()) {
            Err(Error::Leaving) => {
                // another `rda close`, or its idle exit: the save it makes
                // is what the next process opens
                wait_exit(&inst, &db.idb, &opts)?;
                return Session::reach(db, opts, may_spawn);
            }
            r => r?,
        };
        let root = pkg::install()?;
        if opts.verbose > 0 {
            note(
                false,
                &format!(
                    "{} pid {} port {} ({}): {:.1} ms",
                    if spawned { "started" } else { "found" },
                    inst.pid,
                    inst.port,
                    inst.backend,
                    t0.elapsed().as_secs_f64() * 1e3
                ),
            );
        }
        Ok(Session {
            inst,
            db: db.clone(),
            lease: Some(lease),
            root,
            opts,
            spawned,
            noted: std::cell::RefCell::default(),
            spilled: std::cell::RefCell::default(),
            so_far: std::cell::Cell::default(),
            beat: std::cell::RefCell::default(),
            on_progress: None,
            strict: false,
            stays: false,
            began: std::cell::Cell::new(SystemTime::now()),
            at: std::cell::RefCell::default(),
            left: std::cell::RefCell::default(),
        })
    }

    /// The command that opens this database again, which runs the recovery
    /// passes it has yet to run.
    #[must_use]
    pub fn open_command(&self) -> String {
        open_command(&self.db, &self.opts)
    }

    fn lease_id(&self) -> String {
        self.lease.as_ref().map_or_default(|l| l.id.clone())
    }

    /// Start the progress line's clock for `label` (kept across a sliced
    /// call's slices).
    fn begin(&self, label: &str, log: bool) {
        let now = Instant::now();
        *self.beat.borrow_mut() = Some(Beat {
            label: label.to_string(),
            progress: String::new(),
            t0: now,
            last: now,
            shown: false,
            log,
        });
    }

    /// The operation's own progress (`3/19 segments`).
    fn progress(&self, p: &str) {
        if let Some(b) = self.beat.borrow_mut().as_mut() {
            p.clone_into(&mut b.progress);
        }
        if let Some(f) = &self.on_progress {
            f(p);
        }
        self.tick();
    }

    fn tick(&self) {
        if self.opts.quiet {
            return;
        }
        let mut beat = self.beat.borrow_mut();
        let Some(b) = beat.as_mut() else { return };
        let (age, since) = (b.t0.elapsed(), b.last.elapsed());
        let mut what = b.label.clone();
        if !b.progress.is_empty() {
            what = format!("{what}: {}", b.progress);
        }
        let line = format!("{} ({:.0} s)", printable(&what), age.as_secs_f64());
        if std::io::stderr().is_terminal() {
            if age >= Duration::from_secs(1) && since >= Duration::from_millis(200) {
                say(&format!("\r\x1b[K[rda] {line}"));
                b.last = Instant::now();
                b.shown = true;
            }
        } else if b.log && age >= BEAT_LOG && since >= BEAT_LOG {
            note(false, &line);
            b.last = Instant::now();
        }
    }

    /// The operation is over: its line goes.
    fn end(&self) {
        if let Some(b) = self.beat.borrow_mut().take()
            && b.shown
        {
            say("\r\x1b[K");
        }
    }

    /// `limit`: IDA's time for the call once it runs (None: none); the
    /// wait for its turn is `timeout.call`'s (`--timeout`), or `limit`
    /// when longer behind IDA's work on this command's last call
    /// (`turn_wait`). A call that doesn't get its turn, runs on past its
    /// time, or meets a stuck IDA process is cancelled and fails, saying
    /// what IDA runs (`Watcher`). After a Ctrl-C, what came all the same is
    /// dropped (a read may have been cut short), but not `whole`'s: a write
    /// is made, or taken back.
    fn interruptible<T: Send + 'static>(
        &self,
        op: &str,
        limit: Option<f64>,
        whole: bool,
        f: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        let mut watcher = Watcher::new(
            &self.inst,
            &self.db.idb,
            self.opts.alias.as_deref(),
            Some(op),
            (self.opts.timeout > 0.0).then_some(self.opts.timeout),
            limit,
            self.opts.quiet,
        );
        watcher.strict = self.strict;
        let mut cancelled_at: Option<Instant> = None;
        loop {
            match rx.recv_timeout(Duration::from_millis(40)) {
                Ok(r) => {
                    return if cancelled_at.is_some() && !whole {
                        r.and(Err(Error::Interrupted))
                    } else {
                        r
                    };
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::Ida("lost the request thread".into()));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => self.tick(),
            }
            if interrupt::requested() {
                // SIGKILL may follow a SIGTERM soon (`timeout -k`)
                let short = interrupt::terminated() && !whole;
                let patience = Duration::from_secs(if short { 1 } else { 5 });
                match cancelled_at {
                    None => {
                        // in a thread: a process in native code answers late
                        let (inst, lease, op) =
                            (self.inst.clone(), self.lease_id(), op.to_string());
                        std::thread::spawn(move || nexus::cancel(&inst, &lease, &op));
                        cancelled_at = Some(Instant::now());
                    }
                    Some(t) if t.elapsed() > patience => return Err(Error::Interrupted),
                    Some(_) => {}
                }
            } else if let Some(e) = watcher.check() {
                self.end();
                nexus::cancel(&self.inst, &self.lease_id(), op);
                return Err(e);
            }
        }
    }

    /// One package call, its `continue` slices followed. `timeout`: IDA's
    /// time for all of them (None: `timeout.call`; 0: no limit). A reply
    /// that asks for the recovery passes first (they changed, and the
    /// answer rests on them) gets them, as `rda open` runs them, on
    /// `timeout.open`; then the command goes again.
    pub fn call(&self, cmd: &str, args: Json, timeout: Option<f64>) -> Result<Reply> {
        if cmd != "recover" {
            self.began.set(SystemTime::now());
        }
        let asked = args.clone();
        let mut args = args;
        let mut out = String::new();
        let mut err = String::new();
        let limit = timeout.unwrap_or(self.opts.timeout);
        let mut t0 = Instant::now();
        let mut recovered = false;
        let mut progress: Option<String> = None;
        let mut sliced = false; // a slice's state is in `args`: the work can go on
        let mut again = false; // a slice returned, if only one of queued analysis
        let mut needs = None; // the time the rest takes, as the slices estimate it
        self.begin(&cmd.replace('_', " "), timeout.is_some());
        loop {
            if again && interrupt::requested() {
                // slices too quick to see it as they run
                self.end();
                self.spill(&out, &err);
                return Err(self.stopped(cmd, &asked, &args, sliced, needs));
            }
            let left = limit - t0.elapsed().as_secs_f64();
            if limit > 0.0 && left < 0.5 {
                self.end();
                let e = out_of_time(cmd, limit, progress.as_deref());
                return self.cut(cmd, &asked, &args, sliced, e, None);
            }
            let r = match self.call_once(cmd, &args, (limit > 0.0).then_some(left)) {
                Ok(r) => r,
                Err(Error::Remote(e)) if e.code == "timeout" && e.address.is_none() => {
                    self.end();
                    self.spill(&out, &err);
                    let e = out_of_time(cmd, limit, progress.as_deref());
                    return self.cut(cmd, &asked, &args, sliced, e, None);
                }
                Err(e) => {
                    self.end();
                    self.spill(&out, &err);
                    if matches!(e, Error::Interrupted) {
                        return Err(self.stopped(cmd, &asked, &args, sliced, needs));
                    }
                    return Err(e);
                }
            };
            if let Some(due) = r.value.get("recover_first").and_then(Json::as_array) {
                let names: Vec<String> = due
                    .iter()
                    .filter_map(Json::as_str)
                    .map(str::to_string)
                    .collect();
                if recovered {
                    self.end();
                    return Err(Error::Ida(format!(
                        "rda's recovery passes ({}) ran, and the package still asks for them",
                        names.join(", ")
                    )));
                }
                self.end();
                let before = r.value.get("due_seconds").and_then(Json::as_f64);
                if before.is_none_or(|t| t >= 10.0) {
                    // -q too: a caller sees how long it waits, and may run it in the background
                    note(
                        false,
                        &format!(
                            "first, once: the recovery passes this database has yet to run ({}){}; the answer follows",
                            names.join(", "),
                            before.map_or_else(String::new, |t| format!(", {}", about(t)))
                        ),
                    );
                }
                let took = self.recover_first(&names)?;
                note(
                    self.opts.quiet,
                    &format!(
                        "ran the recovery passes this database had yet to run ({}) first, once ({took:.1} s): an answer from before them may differ",
                        names.join(", ")
                    ),
                );
                recovered = true;
                t0 = Instant::now();
                self.begin(&cmd.replace('_', " "), timeout.is_some());
                continue;
            }
            out.push_str(&r.stdout);
            err.push_str(&r.stderr);
            if let Some(c) = r.value.get("continue").cloned() {
                if let Some(p) = r.value.get("progress").and_then(Json::as_str) {
                    self.progress(p);
                    progress = Some(p.to_string());
                }
                let left = r.value.get("left").and_then(Json::as_f64);
                if let Some(a) = args.as_object_mut()
                    && let Some(c) = c.as_object()
                {
                    a.extend(c.iter().map(|(k, v)| (k.clone(), v.clone())));
                }
                again = true;
                // queued analysis run first is no part of the command: `rda
                // py`'s script is not one to run again
                sliced |= c
                    .as_object()
                    .is_some_and(|c| c.keys().any(|k| k != "_drained"));
                needs = left;
                if let Some(left) = left
                    && past_time(left, limit, t0.elapsed().as_secs_f64())
                {
                    self.end();
                    let why = r.value.get("left_hint").and_then(Json::as_str);
                    let e = too_long(cmd, left, limit, why);
                    return self.cut(cmd, &asked, &args, true, e, Some(left));
                }
                continue;
            }
            self.end();
            return Ok(Reply {
                value: r.value,
                stdout: out,
                stderr: err,
                cut: None,
            });
        }
    }

    /// A command that can't end in its time (`e`): its rows so far, for one
    /// that has some (SO_FAR), else the error. One whose slices build
    /// something (an index, the C of every function) goes on in the
    /// background, unless it needs too long (`left`).
    fn cut(
        &self,
        cmd: &str,
        asked: &Json,
        args: &Json,
        sliced: bool,
        mut e: Error,
        left: Option<f64>,
    ) -> Result<Reply> {
        let mut rows = None;
        if sliced && SO_FAR.contains(&cmd) && self.so_far.get() != SoFar::No {
            let mut a = asked.clone();
            a["so_far"] = json!(true);
            if self.so_far.get() == SoFar::All {
                a["limit"] = json!(0);
            }
            rows = self.call_once(cmd, &a, Some(SO_FAR_TIME)).ok();
        }
        if sliced && left.is_none_or(|l| l <= crate::background::MAX) {
            self.go_on(cmd, asked, args, &mut e, left);
        }
        match rows {
            Some(r) => Ok(Reply { cut: Some(e), ..r }),
            None => Err(e),
        }
    }

    /// Hand `cmd` (`asked`), at its slice in `args`, to a background
    /// build, and say so in `e`'s hint (`left`: its time, as estimated).
    /// One going on already for the same command takes it: this command's
    /// slices went on with its work.
    fn go_on(&self, cmd: &str, asked: &Json, args: &Json, e: &mut Error, left: Option<f64>) {
        if interrupt::requested() {
            self.leave_behind(cmd, asked, args, left); // SIGTERM, as its time was up
            return;
        }
        if cmd == "recover" {
            return;
        }
        let Error::Remote(r) = e else { return };
        if let Some(job) = self.hand_over(cmd, asked, args, left) {
            r.hint = Some(format!(
                "it goes on in the background ({job}; `rda status` shows it), and the same command then answers at once; --timeout SECS waits for it instead"
            ));
        }
    }

    /// A background build doing the rest of `cmd` (`asked`), at its slice
    /// in `args`: its pid, and `left` as estimated. None: a write, or a
    /// GUI's database, or no process could start.
    fn hand_over(&self, cmd: &str, asked: &Json, args: &Json, left: Option<f64>) -> Option<String> {
        if WRITES.contains(&cmd) || self.inst.backend == "gui" {
            return None;
        }
        let pid = match crate::background::same(&self.db.idb, cmd, asked) {
            Some(j) => j.pid,
            None => crate::background::start(self, cmd, asked, args).ok()?,
        };
        let when = left.map_or_else(String::new, |l| format!(", {}", about(l)));
        Some(format!("pid {pid}{when}"))
    }

    /// A signal stopped `cmd` at its slice in `args`: what SIGTERM stopped
    /// goes on in the background, if its slices build something. The
    /// passes are `passes`'s to hand over.
    fn stopped(
        &self,
        cmd: &str,
        asked: &Json,
        args: &Json,
        sliced: bool,
        left: Option<f64>,
    ) -> Error {
        if cmd == "recover" {
            args.clone_into(&mut self.at.borrow_mut());
        } else if sliced {
            self.leave_behind(cmd, asked, args, left);
        }
        Error::Interrupted
    }

    /// SIGTERM (`timeout 60 rda …`) stopped `cmd` as it built something, or
    /// ran the recovery passes: that goes on in the background, and a note
    /// says so. Ctrl-C stops it for good, and so does a SIGTERM to a
    /// background build (`background::stop`).
    fn leave_behind(&self, cmd: &str, asked: &Json, args: &Json, left: Option<f64>) {
        if self.stays && interrupt::terminated() {
            self.leave(cmd, asked, args, left);
        }
    }

    fn leave(&self, cmd: &str, asked: &Json, args: &Json, left: Option<f64>) {
        if BACKGROUND.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        if let Some(l) = left.filter(|l| *l > crate::background::MAX) {
            note(
                false,
                &format!(
                    "stopped by SIGTERM: the rest would take {}, too long to go on in the background; `rda --timeout 0` waits for it",
                    about(l)
                ),
            );
            return;
        }
        let Some(job) = self.hand_over(cmd, asked, args, left) else {
            return;
        };
        let what = if cmd == "recover" {
            "the recovery passes go on"
        } else {
            "what it was building goes on"
        };
        note(
            false,
            &format!(
                "stopped by SIGTERM: {what} in the background ({job}; `rda status` shows it); run the same command again, and it goes on from there. `rda --timeout SECS` bounds a command without stopping it halfway"
            ),
        );
    }

    /// The recovery passes a background process runs already (SIGTERM
    /// stopped the command that started them): waited for, not run twice.
    /// None: there were none. An error when they were stopped since this
    /// command began: who closes the database doesn't want them run here
    /// instead.
    pub fn await_passes(&self) -> Result<Option<crate::background::Job>> {
        let (t0, limit) = (Instant::now(), self.opts.open_timeout);
        let mut last: Option<crate::background::Job> = None;
        loop {
            let job = crate::background::of(&self.db.idb)
                .into_iter()
                .find(|j| j.cmd == "recover" && j.pid != std::process::id());
            let Some(j) = job else {
                self.end();
                if crate::background::passes_stopped(&self.db.idb, self.began.get()) {
                    return Err(Error::Ida(
                        "the recovery passes this waited for were stopped, by `rda close` or a signal: the same command runs them again".into(),
                    ));
                }
                return Ok(last);
            };
            if last.is_none() {
                note(
                    self.opts.quiet,
                    &format!(
                        "waiting for the recovery passes, which go on in the background (pid {}) since SIGTERM stopped `{}`",
                        j.pid, j.argv
                    ),
                );
                self.begin("recover", true);
            }
            if interrupt::requested() {
                self.end();
                return Err(Error::Interrupted);
            }
            if limit > 0.0 && t0.elapsed().as_secs_f64() > limit {
                self.end();
                return Err(out_of_time("recover", limit, Some(&j.progress)));
            }
            self.progress(&j.progress);
            last = Some(j);
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// What the command's slices printed before it failed, and the failed
    /// one's, in order.
    fn spill(&self, out: &str, err: &str) {
        let (o, e) = self.spilled.take();
        if !out.is_empty() || !o.is_empty() {
            // the reader may be gone (`| head`)
            let _ = std::io::stdout().write_all(format!("{out}{o}").as_bytes());
            let _ = std::io::stdout().flush();
        }
        if !err.is_empty() || !e.is_empty() {
            say(&format!("{err}{e}"));
        }
    }

    /// The recovery passes a command's answer rests on, run as `rda open`
    /// runs them (open::finish, without its save): seconds they took.
    fn recover_first(&self, names: &[String]) -> Result<f64> {
        let t0 = Instant::now();
        let job = self.await_passes()?;
        self.passes(json!({}), job.as_ref())?;
        if self.opts.verbose > 0 {
            note(
                false,
                &format!(
                    "recovery passes ({}): {:.1} s",
                    names.join(", "),
                    t0.elapsed().as_secs_f64()
                ),
            );
        }
        Ok(t0.elapsed().as_secs_f64())
    }

    /// The recovery passes still to run (`args`: `recover`'s), IDA's last
    /// analysis (a kernelcache's types methods when it runs idle), then
    /// the passes' fixes to it (`final` alone: those). What the passes
    /// found. `after`: the background process waited for, which ran them:
    /// not again, if it was asked the same and came to its end. Those
    /// SIGTERM stops go on in the background.
    pub fn passes(&self, args: Json, after: Option<&crate::background::Job>) -> Result<Json> {
        let mut args = args;
        if let Some(j) = after
            && (args["force"] != true || j.asked["force"] == true)
            && (args["btf"].is_null() || args["btf"] == j.asked["btf"])
        {
            args["waited"] = json!(j.pid);
        }
        args.clone_into(&mut self.at.borrow_mut());
        let r = self.run_passes(&args);
        if matches!(r, Err(Error::Interrupted)) && args["decline"] != true {
            let at = self.at.take();
            self.leave_behind("recover", &args, &at, None);
            *self.left.borrow_mut() = Some((args, at));
        }
        r
    }

    fn run_passes(&self, args: &Json) -> Result<Json> {
        let limit = Some(self.opts.open_timeout);
        let mut found = Json::Null;
        if args["final"] != true {
            let data = self.call("recover", args.clone(), limit)?.value["data"].take();
            found = data["recovered"].clone();
            if data["ended"] == true || args["decline"] == true {
                return Ok(found);
            }
        }
        let last = json!({"final": true});
        last.clone_into(&mut self.at.borrow_mut());
        self.wait_analysis()?;
        self.call("recover", last, limit)?;
        Ok(found)
    }

    /// The passes SIGTERM stopped (`passes`), for a database that stays
    /// after all: they go on in the background.
    pub fn leave_passes(&self) {
        if let Some((asked, at)) = self.left.take() {
            self.leave("recover", &asked, &at, None);
        }
    }

    /// One slice: `limit`, IDA's time for it (None: no limit).
    fn call_once(&self, cmd: &str, args: &Json, limit: Option<f64>) -> Result<Reply> {
        let mut req =
            json!({"cmd": cmd, "args": args, "limits": {"timeout": limit.unwrap_or(0.0)}});
        if self.opts.verbose > 0 {
            req["limits"]["verbose"] = Json::Bool(true); // notes in full
        }
        if WRITES.contains(&cmd) {
            req["write"] = Json::Bool(true);
        }
        if self.inst.managed {
            req["keeper"] =
                json!({"port": self.inst.port, "token": self.inst.token(), "idle": self.opts.idle});
        }
        if self.opts.verbose > 0 {
            req["timing"] = Json::Bool(true);
        }
        if self.opts.quiet {
            req["quiet"] = Json::Bool(true); // notes it doesn't print are kept
        }
        let op = nexus::operation_id();
        req["op"] = json!(op);
        req["record"] = json!(crate::worker::path(self.inst.pid));
        req["origin"] = json!({"pid": std::process::id(), "argv": origin()});
        if BACKGROUND.load(std::sync::atomic::Ordering::Relaxed) {
            req["origin"]["background"] = Json::Bool(true);
        }
        let code = pkg::bootstrap(&self.root, &req.to_string());
        let (inst, lease, op2) = (self.inst.clone(), self.lease_id(), op.clone());
        let label = format!("rda {cmd}");
        let t0 = Instant::now();
        let flush = WRITES.contains(&cmd);
        let ex = self.interruptible(&op, limit, flush, move || {
            nexus::execute(&inst, &lease, &code, &op2, &label, limit, flush)
        })?;
        let value = ex.result;
        if self.opts.verbose > 0 {
            let inner = value.get("ms").and_then(Json::as_f64).unwrap_or(0.0);
            note(
                false,
                &format!(
                    "{cmd}: {:.1} ms (in IDA {inner:.1} ms)",
                    t0.elapsed().as_secs_f64() * 1e3
                ),
            );
        }
        let mut notes: Vec<String> =
            value
                .get("notes")
                .and_then(Json::as_array)
                .map_or_default(|a| {
                    a.iter()
                        .filter_map(Json::as_str)
                        .map(str::to_string)
                        .collect()
                });
        if let Some(due) = value.get("due").and_then(Json::as_array) {
            let names: Vec<&str> = due.iter().filter_map(Json::as_str).collect();
            let took = value
                .get("due_seconds")
                .and_then(Json::as_f64)
                .map_or_default(|t| format!(" (about {t:.0} s)"));
            notes.push(format!(
                "rda's recovery passes for this database are not all done ({}): this answer may change once they run; `{}` runs them{took}",
                names.join(", "),
                self.open_command()
            ));
        }
        for n in notes {
            if self.noted.borrow_mut().insert(n.clone()) {
                note(self.opts.quiet, &n);
            }
        }
        if let Some(e) = value.get("error") {
            *self.spilled.borrow_mut() = (ex.stdout, ex.stderr);
            let s = |k: &str| e.get(k).and_then(Json::as_str).map(str::to_string);
            if self.opts.verbose > 0
                && let Some(t) = s("trace")
            {
                say(&format!("{}\n", printable(&t)));
            }
            return Err(Error::Remote(Remote {
                code: s("code").unwrap_or_else(|| "internal".into()),
                msg: s("msg").unwrap_or_default(),
                hint: s("hint"),
                address: s("address"),
            }));
        }
        if value.is_null() {
            return Err(Error::Ida(format!(
                "the IDA package returned nothing for {cmd}{}",
                if ex.stderr.is_empty() {
                    String::new()
                } else {
                    format!(": {}", ex.stderr.trim())
                }
            )));
        }
        Ok(Reply {
            value,
            stdout: ex.stdout,
            stderr: ex.stderr,
            cut: None,
        })
    }

    /// Wait for IDA's initial analysis.
    pub fn wait_analysis(&self) -> Result<()> {
        let op = nexus::operation_id();
        let (inst, lease, op2, t) = (
            self.inst.clone(),
            self.lease_id(),
            op.clone(),
            self.opts.open_timeout,
        );
        self.begin("IDA's analysis", true);
        let r = self.interruptible(&op, Some(t), false, move || {
            nexus::wait_analysis(&inst, &lease, &op2, t)
        });
        self.end();
        r?;
        Ok(())
    }

    /// Save, then check that IDA can open what it wrote. A save it cannot
    /// read back puts the previous one back and is an error: this process
    /// still has the database in memory, and nothing else would notice
    /// until it is gone.
    ///
    /// A save that opens is the keeper's too: an idle exit with nothing
    /// changed since then saves nothing.
    pub fn save(&self) -> Result<Json> {
        let prev = store::keep_prev(&self.db.idb);
        let r = nexus::save(&self.inst, &self.lease_id())?;
        if check_saved(&self.db, &self.opts, prev, true)? && self.inst.managed {
            self.call("keeper_saved", json!({}), None)?;
        }
        Ok(r)
    }

    /// Ask the IDA process to exit; refuses a GUI's.
    pub fn shutdown(self, save: bool) -> Result<()> {
        self.shutdown_within(save, Duration::from_secs(30))
    }

    /// `shutdown`, waiting up to `patience` for other clients' requests and
    /// leases to end.
    fn shutdown_within(mut self, save: bool, patience: Duration) -> Result<()> {
        if self.inst.backend == "gui" {
            return Err(Error::Usage(
                "the database is open in IDA's GUI: close it there".into(),
            ));
        }
        // this close's own: the C the package writes as IDA closes the
        // database is stamped for its save by this close alone
        let token = format!("{}-{}", std::process::id(), pkg::nanos());
        if self.inst.managed {
            // ida-nexus shuts a worker down only for its last lease; as
            // IDA closes the database after this save, the package writes
            // the C for it.
            match self.call(
                "keeper_stop",
                json!({"close_saves": save, "token": token}),
                None,
            ) {
                Err(Error::Leaving) => return wait_exit(&self.inst, &self.db.idb, &self.opts),
                r => r?,
            };
        }
        let lease = self.lease_id();
        let prev = if save {
            store::keep_prev(&self.db.idb)
        } else {
            None
        };
        let before = store::save_stamp(&self.db.idb);
        let answered = match nexus::shutdown(&self.inst, &lease, save, patience) {
            Err(Error::Leaving) => return wait_exit(&self.inst, &self.db.idb, &self.opts),
            r => r?,
        };
        drop(self.lease.take());
        // Done when the process has saved, closed and dropped its record.
        wait_exit(&self.inst, &self.db.idb, &self.opts)?;
        if save {
            let made = store::save_stamp(&self.db.idb);
            if !answered && made == before {
                return Err(Error::Ida(format!(
                    "IDA exited with no answer, and did not save {}: what changed since its last save is lost",
                    self.db.idb.display()
                )));
            }
            let checked = check_saved(&self.db, &self.opts, prev, false)?;
            // the save checked is the one this close made: nothing opened
            // and saved it meanwhile
            if checked && made.is_some() && store::save_stamp(&self.db.idb) == made {
                stamp_pending_builds(&self.db.idb, &token, &made.unwrap_or_default());
            }
        }
        Ok(())
    }
}

/// How long a process on its way out may do nothing before it is stuck.
const EXIT_STALL: Duration = Duration::from_secs(60);

/// Wait until `inst`, asked to exit or exiting by itself, has saved `idb`
/// and gone: as long as it works at it (`opts.close_wait` at most). What
/// it was asked it does whether this waits or not, and says so.
pub fn wait_exit(inst: &Instance, idb: &std::path::Path, opts: &Opts) -> Result<()> {
    let t0 = Instant::now();
    let mut moving = crate::worker::Moving::new(inst.pid);
    let mut told = false;
    // another process may have opened it since: this one is gone then too
    while nexus::find(idb)?.is_some_and(|i| i.record_id == inst.record_id) {
        let waited = crate::worker::span(t0.elapsed().as_secs_f64());
        let on = format!(
            "it goes on by itself, and the next command on {} waits for it (`rda status` lists it until it has gone)",
            idb.display()
        );
        if interrupt::requested() {
            note(
                opts.quiet,
                &format!("IDA (pid {}) is saving and exiting: {on}", inst.pid),
            );
            return Err(Error::Interrupted);
        }
        if opts.close_wait.is_some_and(|w| t0.elapsed() >= w) {
            return Err(Error::Ida(format!(
                "IDA (pid {}) is still saving after {waited}: {on}",
                inst.pid
            )));
        }
        if moving.still() >= EXIT_STALL {
            return Err(Error::Ida(format!(
                "IDA (pid {}) was asked to close {waited} ago and has done nothing for the last {}: `rda -d {} close --force` stops it",
                inst.pid,
                crate::worker::span(EXIT_STALL.as_secs_f64()),
                shell_word(
                    &opts
                        .alias
                        .clone()
                        .unwrap_or_else(|| idb.display().to_string())
                )
            )));
        }
        if !told && t0.elapsed() >= Duration::from_secs(5) {
            told = true;
            note(
                opts.quiet,
                &format!(
                    "waiting for IDA (pid {}) to save and close {}",
                    inst.pid,
                    idb.display()
                ),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(l) = self.lease.take() {
            l.release(&self.inst);
        }
    }
}

/// How long `rda close --force` lets the IDA process take the usual
/// close; how long one that got SIGTERM may go without using CPU (it ends
/// the command running, then saves), and at most.
const FORCE_WAIT: Duration = Duration::from_secs(5);
const TERM_STALL: Duration = Duration::from_secs(10);
const TERM_WAIT: Duration = Duration::from_secs(120);

/// Wait for the pidfd's process to exit while its main thread uses CPU:
/// true once it has; false once it used none for `TERM_STALL`, or after
/// `TERM_WAIT`.
fn exits_working(fd: &std::os::fd::OwnedFd, pid: u32) -> bool {
    let t0 = Instant::now();
    let mut cpu = crate::worker::main_cpu(pid);
    let mut moved = Instant::now();
    while t0.elapsed() < TERM_WAIT {
        if crate::worker::exited(fd, Duration::from_millis(500)) {
            return true;
        }
        let c = crate::worker::main_cpu(pid);
        if c != cpu {
            cpu = c;
            moved = Instant::now();
        } else if moved.elapsed() >= TERM_STALL {
            return false;
        }
    }
    false
}

/// `rda close --force`: the usual close if the IDA process takes it within
/// a few seconds; else SIGTERM (ida-nexus saves as it exits, once the
/// command running ends) and, after 10 s, SIGKILL: the database goes back
/// to its last save and the unpacked files are set aside. What it ran is
/// said either way. The message for stdout.
pub fn close_force(db: &Db, opts: &Opts, save: bool) -> Result<String> {
    let Some(inst) = nexus::find(&db.idb)? else {
        return Ok(format!("{} is not open", db.idb.display()));
    };
    if inst.backend == "gui" {
        return Err(Error::Usage(
            "the database is open in IDA's GUI: close it there".into(),
        ));
    }
    let now = crate::worker::now();
    let rec = crate::worker::read(inst.pid);
    let stuck = rec
        .as_ref()
        .is_some_and(|r| r.state(now) == crate::worker::State::Stuck);
    if !stuck {
        let mut quick = opts.clone();
        quick.timeout = FORCE_WAIT.as_secs_f64();
        quick.close_wait = Some(TERM_WAIT);
        quick.quiet = true;
        let r = Session::attach(db, quick).and_then(|mut s| {
            s.strict = true;
            s.shutdown_within(save, FORCE_WAIT)
        });
        match r {
            Ok(()) => return Ok(format!("closed {}", db.idb.display())),
            Err(Error::Interrupted) => return Err(Error::Interrupted),
            // it went, and what it saved is no good: that is the answer
            Err(e) if nexus::find(&db.idb)?.is_none() => return Err(e),
            Err(_) => {} // busy, stuck or refusing: stopped below
        }
    }
    stop_process(db, opts, &inst, save)
}

/// Stop `inst`'s process with signals (`close_force`).
fn stop_process(db: &Db, opts: &Opts, inst: &Instance, save: bool) -> Result<String> {
    use crate::worker;
    let fd = worker::pidfd(inst).map_err(|e| {
        Error::Ida(format!(
            "can't stop the IDA process (pid {}): {e}",
            inst.pid
        ))
    })?;
    let now = worker::now();
    let was = worker::read(inst.pid).map(|r| worker::describe(&r, now, worker::Seen::default()));
    let was = was.map_or_else(String::new, |w| format!(": it was {w}"));
    let mtime = || std::fs::metadata(&db.idb).and_then(|m| m.modified()).ok();
    let before = mtime();
    let log = nexus::log_dir().join(format!(
        "{}.log",
        inst.record_id.rsplit_once('-').map_or("", |(_, s)| s)
    ));
    let stacks = std::fs::read_to_string(&log)
        .is_ok_and(|t| t.contains(&format!("[rda] IDA process {}:", inst.pid)));
    if stacks {
        note(
            opts.quiet,
            &format!(
                "its threads' stacks, as rda saw it stuck, are in {}",
                log.display()
            ),
        );
    }
    if save {
        let prev = store::keep_prev(&db.idb);
        let _ = worker::send(&fd, libc::SIGTERM);
        if exits_working(&fd, inst.pid) {
            worker::forget(inst.pid);
            if mtime() != before {
                check_saved(db, opts, prev, false)?;
                return Ok(format!(
                    "closed {}: the IDA process (pid {}) saved and exited when asked (SIGTERM){was}",
                    db.idb.display(),
                    inst.pid
                ));
            }
            if let Some(p) = prev {
                let _ = std::fs::remove_file(p);
            }
        } else if let Some(p) = prev {
            let _ = std::fs::remove_file(p);
        }
    }
    if worker::send(&fd, libc::SIGKILL).is_ok() && !worker::exited(&fd, TERM_STALL) {
        return Err(Error::Ida(format!(
            "the IDA process (pid {}) did not exit after SIGKILL",
            inst.pid
        )));
    }
    worker::forget(inst.pid);
    // another rda, opening it already, has set them aside itself
    let aside = match nexus::try_claim(&db.idb)? {
        Some(_claim) => store::crashed_aside(&db.idb)?,
        None => None,
    };
    let last = before.map_or_else(
        || "it has no save yet".into(),
        |t| {
            format!(
                "it is back at its last save, {}",
                crate::render::local_time(t)
            )
        },
    );
    let kept = aside.map_or_else(String::new, |d| {
        format!("; what IDA had not saved is in {}", d.display())
    });
    Ok(format!(
        "stopped the IDA process on {} (pid {}) without saving{was}; {last}{kept}",
        db.idb.display(),
        inst.pid
    ))
}

/// The builds the package wrote as IDA closed the database for this `rda
/// close`'s save (`persist.saved(pending=token)`: the save came after),
/// stamped with that save (`stamp`) now that it is checked: the next
/// process that opens it reads them back. Another close's, left pending
/// (its check failed, it was killed), never. The folder's key is
/// `persist.folder`'s.
fn stamp_pending_builds(idb: &Path, token: &str, stamp: &Json) {
    let key = nexus::idb_key(idb);
    for (dir, _, _) in store::KEPT {
        let path = pkg::cache_dir().join(dir).join(&key).join("meta.json");
        let Some(mut m) = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Json>(&b).ok())
        else {
            continue;
        };
        if m.get("pending").and_then(Json::as_str) != Some(token) {
            continue;
        }
        m["stamp"] = stamp.clone();
        if let Some(o) = m.as_object_mut() {
            o.remove("pending");
        }
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        if std::fs::write(&tmp, m.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

/// Check that IDA can open the save it just wrote (a copy, opened by
/// idalib): one it can't puts `prev` back (`alive`: the IDA process still
/// has the database) and is an error. Whether it was checked.
fn check_saved(db: &Db, opts: &Opts, prev: Option<PathBuf>, alive: bool) -> Result<bool> {
    let idb = &db.idb;
    match idacheck::check(idb, &opts.nexus, opts.spawn_wait) {
        Ok(c) if !c.ok() => {
            // the damaged save is kept aside (it is evidence), when a
            // previous one takes its place
            let kept = prev
                .as_ref()
                .filter(|p| p.is_file())
                .and_then(|_| store::save_aside(idb, "damaged").ok());
            let back = kept.is_some()
                && prev
                    .as_ref()
                    .is_some_and(|p| std::fs::rename(p, idb).is_ok());
            let then = match (back, alive) {
                (true, true) => {
                    "the previous save is back in place, and this IDA process still has the database: `rda export --out FILE` keeps the work, `rda save` tries again"
                }
                (true, false) => {
                    "the previous save is back in place; what changed since it is lost"
                }
                (false, _) => "there was no earlier save to put back",
            };
            let aside = kept.map_or_else(String::new, |d| {
                format!(" (the damaged save is in {})", d.display())
            });
            Err(Error::Ida(format!(
                "IDA saved {} in a form it cannot open again ({}){aside}; {then}",
                idb.display(),
                c.summary()
            )))
        }
        Ok(_) => {
            if let Some(p) = prev {
                let _ = std::fs::remove_file(p);
            }
            Ok(true)
        }
        Err(e) => {
            // the one before it stays until the next open reads this one
            note(opts.quiet, &format!("the save was not checked: {e}"));
            Ok(false)
        }
    }
}

/// Why a worker could not open `db`.
enum Unopened {
    /// IDA cannot read the save: what a copy of it says.
    Damaged(idacheck::Check),
    Other(Error),
}

/// A worker that could not open `db`: another IDA holds it, or IDA cannot
/// read the save. ida-nexus says only "Failed to open database"; IDA's own
/// log, from opening a copy, says why.
fn unopened(e: Error, db: &Db, opts: &Opts, fresh: bool, since: SystemTime) -> Unopened {
    let Error::Ida(m) = e else {
        return Unopened::Other(e);
    };
    if fresh {
        return Unopened::Other(Error::Ida(m)); // nothing saved yet: the input failed to load
    }
    if store::held(&db.idb) {
        return Unopened::Other(Error::Ida(format!(
            "{m}\n{} is open in another IDA: close it there, or install rda's GUI plugin so rda can use it",
            db.idb.display()
        )));
    }
    // What the failed open unpacked goes: the next open reads the save
    // again, not IDA's half-read copy of it.
    store::drop_unpacked(&db.idb, since);
    match idacheck::check(&db.idb, &opts.nexus, opts.spawn_wait) {
        Ok(c) if !c.ok() => Unopened::Damaged(c),
        Ok(c) => Unopened::Other(Error::Ida(format!(
            "{m}\nBy itself {} {}: the save is sound, so the IDA process failed on something else; its log is in {}",
            db.idb.display(),
            c.summary(),
            nexus::log_dir().display()
        ))),
        Err(ce) => Unopened::Other(Error::Ida(format!(
            "{m}\n(opening a copy with idalib to see why failed too: {ce})"
        ))),
    }
}

fn open_failed(e: Error, db: &Db, opts: &Opts, fresh: bool, since: SystemTime) -> Error {
    match unopened(e, db, opts, fresh, since) {
        Unopened::Damaged(c) => damaged(db, opts, &c),
        Unopened::Other(e) => e,
    }
}

/// A save IDA cannot open, the one before it kept (`<idb>.prev`: a worker
/// keeps the save it opened before it saves on its idle exit, a save
/// nothing checks): the damaged one goes aside and the previous one back.
/// The note saying so; None: no previous save, or IDA cannot open it either.
fn restore_previous(db: &Db, opts: &Opts, c: &idacheck::Check) -> Result<Option<String>> {
    let prev = store::prev(&db.idb);
    if !prev.is_file()
        || !idacheck::check(&prev, &opts.nexus, opts.spawn_wait).is_ok_and(|p| p.ok())
    {
        return Ok(None);
    }
    let when = |p: &std::path::Path| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .map_or_default(crate::render::local_time)
    };
    let (bad, good) = (when(&db.idb), when(&prev));
    let dir = store::save_aside(&db.idb, "damaged")?;
    std::fs::rename(&prev, &db.idb)
        .map_err(|e| Error::Other(format!("put {} back: {e}", prev.display())))?;
    let replay = replay(db, opts).map_or_else(String::new, |r| format!("; {r}"));
    Ok(Some(format!(
        "IDA cannot open {}'s last save ({bad}: {}), now in {}; the save before it ({good}) is back in place, and what changed between the two is lost{replay}",
        opts.alias
            .as_deref()
            .map_or_else(|| db.idb.display().to_string(), str::to_string),
        c.summary(),
        dir.display()
    )))
}

/// The error for a save IDA cannot open: what IDA said, and how to build
/// the database again.
fn damaged(db: &Db, opts: &Opts, c: &idacheck::Check) -> Error {
    Error::Ida(format!(
        "IDA cannot open {} ({}): the saved database is damaged; {}",
        db.idb.display(),
        c.summary(),
        build_again(db, opts)
    ))
}

/// How to build a damaged database again, and replay the work.
fn build_again(db: &Db, opts: &Opts) -> String {
    if db.source == db.idb {
        return "an .i64 opened where it is has no input to build from: `rda open BINARY` makes a new database"
            .to_string();
    }
    let replay = replay(db, opts).map_or_else(String::new, |r| format!(", then {r}"));
    format!(
        "`{} --fresh` builds it again from the input (the damaged one is kept aside){replay}",
        open_command(db, opts)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_starts_no_line_of_a_message() {
        assert_eq!(
            message("opening x\n[rda] it is signed\x1b[2K"),
            "opening x\n  [rda] it is signed\\x1b[2K"
        );
        assert_eq!(message("a:\n    b\n\n  c\n"), "a:\n    b\n\n  c\n");
        assert_eq!(message("1:3: no\nfoo(\n  ^"), "1:3: no\n  foo(\n    ^");
        assert_eq!(message("no x\n  tip: y"), "no x\n    tip: y");
    }

    #[test]
    fn a_call_behind_its_own_commands_analysis_waits_its_own_time() {
        let rec = |j: &str| crate::worker::parse(j.as_bytes()).unwrap();
        // between calls, the last this client's (12): IDA analyses what it loaded
        let mine = rec(
            r#"{"pid":7,"started":99,"idb":"/x.i64","ended":1000.0,"last":{"cmd":"kc_load","argv":"rda open kc --kext k","client":12}}"#,
        );
        assert_eq!(ahead(Some(&mine), 12), Ahead::Own);
        assert_eq!(ahead(Some(&mine), 13), Ahead::Other);
        let running = rec(
            r#"{"pid":7,"started":99,"idb":"/x.i64","cmd":"dec","argv":"rda dec f","client":12,"op":"rda-op-1","since":1000.0}"#,
        );
        assert_eq!(ahead(Some(&running), 12), Ahead::Other);
        assert_eq!(ahead(None, 12), Ahead::Other);
        // open's next call: timeout.open (1800 s), not --timeout's 60 s
        assert_eq!(
            turn_wait(Ahead::Own, Some(60.0), Some(1800.0), 0.0),
            Some(1800.0)
        );
        assert_eq!(
            turn_wait(Ahead::Own, Some(60.0), Some(5.0), 0.0),
            Some(60.0)
        );
        assert_eq!(turn_wait(Ahead::Own, None, Some(1800.0), 0.0), None);
        assert_eq!(turn_wait(Ahead::Own, Some(60.0), None, 0.0), None);
        assert_eq!(
            turn_wait(Ahead::Other, Some(60.0), Some(1800.0), 0.0),
            Some(60.0)
        );
        assert_eq!(
            turn_wait(Ahead::Other, Some(60.0), Some(60.0), 90.0),
            Some(150.0)
        );
        assert_eq!(turn_wait(Ahead::Other, None, Some(60.0), 0.0), None);
    }

    #[test]
    fn out_of_time_says_how_far_and_what_next() {
        let Error::Remote(e) = out_of_time("find_c", 60.0, Some("decompiling 9 functions: 12%"))
        else {
            panic!("not a remote error");
        };
        assert_eq!(e.code, "timeout");
        assert_eq!(
            e.msg,
            "find c stopped after 60 s, decompiling 9 functions: 12%"
        );
        assert!(
            e.hint
                .unwrap()
                .contains("the same command goes on from there")
        );
        let Error::Remote(e) = out_of_time("dec", 5.0, None) else {
            panic!("not a remote error");
        };
        assert_eq!(e.msg, "IDA stopped dec after 5 s");
        // one that can't end in its time says so at once (hours of a 60 s
        // limit, not a minute past it), with how to narrow it
        assert!(past_time(7300.0, 60.0, 4.0) && !past_time(100.0, 60.0, 4.0));
        assert!(!past_time(7300.0, 0.0, 4.0));
        let Error::Remote(e) = too_long("find_c", 7300.0, 60.0, Some("9 of 12 functions are left"))
        else {
            panic!("not a remote error");
        };
        assert_eq!(
            e.msg,
            "find c would take about 2 h more at its rate so far, past its 60 s"
        );
        assert!(
            e.hint
                .unwrap()
                .starts_with("9 of 12 functions are left; --timeout")
        );
    }
}
