//! A command's calls into the package: their slices, their time, the line
//! that shows how far a long one is.

use std::io::{IsTerminal, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Value as Json, json};

use super::watch::Watcher;
use super::{BACKGROUND, Reply, Session, SoFar, WRITES, origin};
use crate::error::{Error, Remote, Result};
use crate::nexus;
use crate::{interrupt, pkg, say};

/// The reads that give the rows they have when their time is up (asked
/// with `so_far`), and how long that may take, in seconds.
const SO_FAR: &[&str] = &["find_c"];

const SO_FAR_TIME: f64 = 20.0;

/// A command out of its time: how far it got, and what running it again
/// does.
pub(super) fn out_of_time(cmd: &str, limit: f64, progress: Option<&str>) -> Error {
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
fn past_time(left: f64, limit: f64, spent: f64, likely_read: bool) -> bool {
    let sure = if likely_read { 1.5 } else { 4.0 };
    limit > 0.0 && left > sure * (limit - spent)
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
pub(super) fn about(secs: f64) -> String {
    if secs < 90.0 {
        format!("about {secs:.0} s")
    } else if secs < 5400.0 {
        format!("about {:.0} min", secs / 60.0)
    } else {
        format!("about {:.0} h", secs / 3600.0)
    }
}

/// A long operation's progress on stderr: on a terminal one line, rewritten
/// from the first second; in a pipe or a log, for what takes minutes by
/// design (`Beat::log`: an open, an export, a diff's matching, the C of
/// many functions), a line every 30 s once it passes 30 s, so it shows it
/// is alive. Other commands print none in a pipe: what
/// reads it sees the answer whole (an agent's shell), and a command out of
/// time says how far it got.
pub(super) struct Beat {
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

impl Session {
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
                    say::note(
                        false,
                        &format!(
                            "first, once: the recovery passes this database has yet to run ({}){}; the answer follows",
                            names.join(", "),
                            before.map_or_else(String::new, |t| format!(", {}", about(t)))
                        ),
                    );
                }
                let took = self.recover_first(&names)?;
                say::note(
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
                    && past_time(
                        left,
                        limit,
                        t0.elapsed().as_secs_f64(),
                        r.value["likely_read"] == true,
                    )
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

    /// One slice: `limit`, IDA's time for it (None: no limit).
    pub(super) fn call_once(&self, cmd: &str, args: &Json, limit: Option<f64>) -> Result<Reply> {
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
            say::note(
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
                say::note(self.opts.quiet, &n);
            }
        }
        if let Some(e) = value.get("error") {
            *self.spilled.borrow_mut() = (ex.stdout, ex.stderr);
            let s = |k: &str| e.get(k).and_then(Json::as_str).map(str::to_string);
            if self.opts.verbose > 0
                && let Some(t) = s("trace")
            {
                say::say(&format!("{}\n", say::printable(&t)));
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

    /// `limit`: IDA's time for the call once it runs (None: none); the
    /// wait for its turn is `timeout.call`'s (`--timeout`), or `limit`
    /// when longer behind IDA's work on this command's last call
    /// (`turn_wait`). A call that doesn't get its turn, runs on past its
    /// time, or meets a stuck IDA process is cancelled and fails, saying
    /// what IDA runs (`Watcher`). After a Ctrl-C, what came all the same is
    /// dropped (a read may have been cut short), but not `whole`'s: a write
    /// is made, or taken back.
    pub(super) fn interruptible<T: Send + 'static>(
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
            say::say(&format!("{err}{e}"));
        }
    }

    /// Start the progress line's clock for `label` (kept across a sliced
    /// call's slices).
    pub(super) fn begin(&self, label: &str, log: bool) {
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
    pub(super) fn progress(&self, p: &str) {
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
        let line = format!("{} ({:.0} s)", say::printable(&what), age.as_secs_f64());
        if std::io::stderr().is_terminal() {
            if age >= Duration::from_secs(1) && since >= Duration::from_millis(200) {
                say::say(&format!("\r\x1b[K[rda] {line}"));
                b.last = Instant::now();
                b.shown = true;
            }
        } else if b.log && age >= BEAT_LOG && since >= BEAT_LOG {
            say::note(false, &line);
            b.last = Instant::now();
        }
    }

    /// The operation is over: its line goes.
    pub(super) fn end(&self) {
        if let Some(b) = self.beat.borrow_mut().take()
            && b.shown
        {
            say::say("\r\x1b[K");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(past_time(7300.0, 60.0, 4.0, false) && !past_time(100.0, 60.0, 4.0, false));
        assert!(!past_time(7300.0, 0.0, 4.0, true));
        // sooner once what most likely has the pattern is read
        assert!(past_time(100.0, 60.0, 4.0, true) && !past_time(80.0, 60.0, 4.0, true));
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
