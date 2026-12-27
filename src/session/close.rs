//! Ending a database's IDA process: asked, or by force; and whether what it
//! saved can be opened.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};

use super::{Opts, Session};
use crate::error::{Error, Result};
use crate::nexus::{self, Instance};
use crate::store::{self, Db};
use crate::{idacheck, interrupt, pkg, say};

impl Session {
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
        if !save {
            store::unsaved::dropped(&self.db.idb, self.inst.pid);
        } else {
            let made = store::save_stamp(&self.db.idb);
            if !answered && made == before {
                return Err(Error::Ida(format!(
                    "IDA exited with no answer, and did not save {}: what changed since its last save is lost{}",
                    self.db.idb.display(),
                    lost(&self.db.idb)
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
            say::note(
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
                say::shell_word(
                    &opts
                        .alias
                        .clone()
                        .unwrap_or_else(|| idb.display().to_string())
                )
            )));
        }
        if !told && t0.elapsed() >= Duration::from_secs(5) {
            told = true;
            say::note(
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
        say::note(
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
    let left = store::unsaved::read(&db.idb);
    let lost = left.as_ref().and_then(|u| u.told(&db.idb));
    let aside = match nexus::try_claim(&db.idb)? {
        Some(_claim) => store::crashed_aside(&db.idb, left.as_ref())?,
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
        let lost = lost.map_or_else(String::new, |l| format!(": {l}"));
        format!("; what IDA had not saved is in {}{lost}", d.display())
    });
    Ok(format!(
        "stopped the IDA process on {} (pid {}) without saving{was}; {last}{kept}",
        db.idb.display(),
        inst.pid
    ))
}

/// `: 2 changes to make again: …`, of the process gone from `idb`, whose
/// list goes; or nothing.
fn lost(idb: &Path) -> String {
    let left = store::unsaved::read(idb);
    store::unsaved::forget(idb);
    left.and_then(|u| u.told(idb))
        .map_or_else(String::new, |l| format!(": {l}"))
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
pub(super) fn check_saved(
    db: &Db,
    opts: &Opts,
    prev: Option<PathBuf>,
    alive: bool,
) -> Result<bool> {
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
                    "the previous save is back in place, and this IDA process still has the database: `rda export --out FILE` keeps the work, `rda save` tries again".into()
                }
                (true, false) => format!(
                    "the previous save is back in place; what changed since it is lost{}",
                    lost(idb)
                ),
                (false, _) => "there was no earlier save to put back".to_string(),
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
            if !alive {
                store::unsaved::forget(idb);
            }
            Ok(true)
        }
        Err(e) => {
            // the one before it stays until the next open reads this one
            say::note(opts.quiet, &format!("the save was not checked: {e}"));
            Ok(false)
        }
    }
}
