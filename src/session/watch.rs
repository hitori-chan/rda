//! Watching the IDA process a command waits for: whose turn it is, what it
//! runs, and whether it is stuck.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::error::Error;
use crate::nexus::Instance;
use crate::say;

/// How long past its time a call may run before rda gives up on it: what
/// IDA does after the deadline (Hex-Rays stops at the next check, the
/// reply is made) takes seconds.
const GRACE: f64 = 30.0;

/// What a command waiting for its turn is behind.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Ahead {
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
pub(super) struct Watcher {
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
    pub(super) strict: bool,
}

impl Watcher {
    pub(super) fn new(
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
            db_arg: say::shell_word(
                &alias.map_or_else(|| idb.display().to_string(), str::to_string),
            ),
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
    pub(super) fn check(&mut self) -> Option<Error> {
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
                say::note(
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

    pub(super) fn stuck(&self, msg: &str) -> Error {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
