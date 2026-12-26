//! The recovery passes a command runs or waits for, and what a signal stops
//! of them going on in the background.

use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};

use super::calls::{about, out_of_time};
use super::{BACKGROUND, Session, WRITES};
use crate::error::{Error, Result};
use crate::{interrupt, say};

impl Session {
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

    /// The recovery passes a command's answer rests on, run as `rda open`
    /// runs them (open::finish, without its save): seconds they took.
    pub(super) fn recover_first(&self, names: &[String]) -> Result<f64> {
        let t0 = Instant::now();
        let job = self.await_passes()?;
        self.passes(json!({}), job.as_ref())?;
        if self.opts.verbose > 0 {
            say::note(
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
                say::note(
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

    /// The passes SIGTERM stopped (`passes`), for a database that stays
    /// after all: they go on in the background.
    pub fn leave_passes(&self) {
        if let Some((asked, at)) = self.left.take() {
            self.leave("recover", &asked, &at, None);
        }
    }

    /// Hand `cmd` (`asked`), at its slice in `args`, to a background
    /// build, and say so in `e`'s hint (`left`: its time, as estimated).
    /// One going on already for the same command takes it: this command's
    /// slices went on with its work.
    pub(super) fn go_on(
        &self,
        cmd: &str,
        asked: &Json,
        args: &Json,
        e: &mut Error,
        left: Option<f64>,
    ) {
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
    pub(super) fn stopped(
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
            say::note(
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
        say::note(
            false,
            &format!(
                "stopped by SIGTERM: {what} in the background ({job}; `rda status` shows it); run the same command again, and it goes on from there. `rda --timeout SECS` bounds a command without stopping it halfway"
            ),
        );
    }
}
