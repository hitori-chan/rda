//! One database's IDA process, as a command uses it: found through ida-nexus
//! or started, held by a lease for the command's life, called through the
//! in-IDA package. Ctrl-C cancels the running operation.

mod calls;
mod close;
mod passes;
mod unopened;
mod watch;

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Value as Json, json};

use calls::Beat;
use close::check_saved;
use unopened::{Unopened, build_again, damaged, open_failed, restore_previous, unopened};
use watch::Watcher;

use crate::error::{Error, Result};
use crate::nexus::{self, Instance, Lease};
use crate::store::{self, Db};
use crate::{idacheck, interrupt, pkg, say};

pub use close::{close_force, wait_exit};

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

/// This command as its IDA process records it (`rda status`, a waiting
/// command's error): `rda` and the words after it; a background build's,
/// the command that started it.
#[must_use]
pub fn origin() -> String {
    ORIGIN
        .get_or_init(|| {
            let mut w = vec!["rda".to_string()];
            w.extend(crate::app::argv().map(|a| say::shell_word(&a)));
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

/// `rda open` for `db`: by its alias, else by its input (and images).
#[must_use]
pub fn open_command(db: &Db, opts: &Opts) -> String {
    if let Some(a) = &opts.alias {
        return format!("rda open {}", say::shell_word(a));
    }
    let mut c = format!(
        "rda open {}",
        say::shell_word(&db.input.display().to_string())
    );
    if let Some(cache) = &db.cache {
        for i in &cache.images {
            c.push_str(&format!(" {} {}", cache.kind.flag(), say::shell_word(i)));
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
        say::shell_word(&target),
        say::shell_word(&shown.display().to_string())
    )
}

/// Before IDA starts on `db`: how the last process on it ended, if not as
/// it should, in a note, and what that one unpacked out of the way. The
/// changes it listed, for the save it made that IDA may not open.
fn how_it_was_left(db: &Db, opts: &Opts, fresh: bool) -> Result<Option<store::Unsaved>> {
    let idb = &db.idb;
    let gone = crate::worker::take_gone(idb);
    let mut left = store::unsaved::read(idb);
    let lost = left.as_ref().and_then(|u| u.told(idb));
    let lost = lost.map_or_else(String::new, |l| format!(": {l}"));
    if let Some(n) = gone.as_ref().and_then(crate::worker::damaged_exit) {
        let replay = replay(db, opts).map_or_else(String::new, |r| format!("; {r}"));
        say::note(opts.quiet, &format!("{n}{lost}{replay}"));
        left = None; // told
    }
    let how = gone
        .as_ref()
        .map_or_else(|| "died without saving".into(), crate::worker::how_it_ended);
    let how = format!("the last IDA process on {} {how}", idb.display());
    if let Some(dir) = store::crashed_aside(idb, left.as_ref())? {
        let now = if fresh {
            "it had no save, so IDA analyses the file again"
        } else {
            "reopened from the last save"
        };
        say::note(
            opts.quiet,
            &format!(
                "{how}: {now}; what it had not saved is in {}{lost}",
                dir.display()
            ),
        );
    } else if gone.is_some() && left.is_some() {
        say::note(
            opts.quiet,
            &format!("{how}: reopened from the last save, which has every change made before it"),
        );
    }
    Ok(left)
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
                        say::note(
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
                    say::note(
                        opts.quiet,
                        &format!(
                            "opening {} (new database: IDA analyses it first)",
                            db.input.display()
                        ),
                    );
                }
                let left = how_it_was_left(db, &opts, fresh)?;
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
                            let Some(back) = restore_previous(db, &opts, &c, left.as_ref())? else {
                                return Err(damaged(db, &opts, &c));
                            };
                            let i = spawn().map_err(|e| open_failed(e, db, &opts, false, since))?;
                            say::note(opts.quiet, &back);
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
            say::note(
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
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(l) = self.lease.take() {
            l.release(&self.inst);
        }
    }
}
