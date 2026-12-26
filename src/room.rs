//! Room for one more IDA process. Each keeps its database in memory, and
//! stays up `worker.idle` seconds after its last command: a session that
//! walks through many databases fills a small machine with idle ones, and
//! the next IDA starts in swap. So before one starts while memory is short
//! (or `worker.max` are up), idle ones rda started exit early, the longest
//! idle first, as they would by themselves: saved and checked if they
//! changed (`keeper.leave`), the C and the indexes kept.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::interrupt;
use crate::nexus::{self, Instance};
use crate::say;
use crate::session::{Opts, Session};
use crate::store::Db;
use crate::worker::{self, State};

/// An IDA process idle for less is between two commands of someone's.
const BETWEEN: f64 = 60.0;

/// How long one may take to save and exit before another is asked.
const LEAVES: Duration = Duration::from_secs(60);

/// The machine's memory, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Memory {
    total: u64,
    available: u64,
}

fn memory() -> Option<Memory> {
    parse(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

fn parse(meminfo: &str) -> Option<Memory> {
    let kb = |k: &str| {
        meminfo
            .lines()
            .find_map(|l| l.strip_prefix(k)?.trim().strip_suffix("kB"))
            .and_then(|n| n.trim().parse::<u64>().ok())
    };
    Some(Memory {
        total: kb("MemTotal:")? * 1024,
        available: kb("MemAvailable:")? * 1024,
    })
}

/// What an IDA process on `db` will take, about: 150 MB and twice its
/// `.i64` (measured, 17 to 240 MB ones; an index takes as much again), a
/// new one by its input. At most 3 GB: a guess shouldn't close them all.
fn need(db: &Db) -> u64 {
    let len = |p: &std::path::Path| std::fs::metadata(p).map_or(0, |m| m.len());
    let of = if db.exists() {
        2 * len(&db.idb)
    } else {
        4 * len(&db.input).max(len(&db.source))
    };
    (of + (150 << 20)).min(3 << 30)
}

impl Memory {
    /// Too little is left for a process taking `need` and a sixteenth of
    /// the machine's besides.
    fn short(self, need: u64) -> bool {
        self.available < need + self.total / 16
    }
}

/// An idle IDA process rda started: its database, and since when.
struct Idle {
    inst: Instance,
    idb: PathBuf,
    since: f64,
}

/// The IDA processes rda started and runs commands in: how many, and the
/// idle ones, the longest idle first. A GUI's, another tool's, one a build
/// goes on in: none of them.
fn running(but: &Db) -> (usize, Vec<Idle>) {
    let now = worker::now();
    let key = nexus::idb_key(&but.idb);
    let ours: Vec<(Instance, worker::Record)> = nexus::instances()
        .into_iter()
        .filter(|i| i.managed && i.backend != "gui" && i.idb_key != key)
        .filter_map(|i| worker::read(i.pid).map(|r| (i, r)))
        .collect();
    let n = ours.len();
    let mut idle: Vec<Idle> = ours
        .into_iter()
        .filter(|(_, r)| r.state(now) == State::Idle)
        .filter_map(|(inst, r)| {
            let idb = PathBuf::from(&inst.idb_path);
            Some(Idle {
                since: r.ended?,
                inst,
                idb,
            })
        })
        .filter(|i| crate::background::of(&i.idb).is_empty())
        .collect();
    idle.sort_by(|a, b| a.since.total_cmp(&b.since));
    (n, idle)
}

/// Before an IDA process starts on `db`: idle ones go while memory is
/// short for it, or while `worker.max` or more are up. Never fails the
/// command: with none to close it says that memory is short, and starts.
pub fn make(db: &Db, opts: &Opts) {
    let need = need(db);
    let max = usize::try_from(opts.max).unwrap_or(usize::MAX);
    let over = |n: usize| max > 0 && n >= max;
    let short = || memory().filter(|m| m.short(need));
    let was = short();
    let (mut n, idle) = running(db);
    if was.is_none() && !over(n) {
        return;
    }
    let mut closed: Vec<String> = Vec::new();
    for i in idle {
        if interrupt::requested() {
            return;
        }
        let many = over(n);
        let between = worker::now() - i.since < BETWEEN;
        if !many && (between || short().is_none()) {
            continue;
        }
        if leave(&i, opts) {
            n -= 1;
            closed.push(crate::store::name_of(&i.idb));
        }
    }
    let size = crate::render::size_text;
    let why = match was {
        Some(m) => format!("memory is short ({} available)", size(m.available)),
        None => format!("worker.max is {max}"),
    };
    if !closed.is_empty() {
        say::note(
            opts.quiet,
            &format!(
                "{why}: closed the longest idle first, saved: {}",
                closed.join(", ")
            ),
        );
    }
    if let Some(m) = short() {
        say::note(
            opts.quiet,
            &format!(
                "memory is short ({} available) and IDA may take {} here: it will be slow if it swaps{}",
                size(m.available),
                size(need),
                match n {
                    0 => String::new(),
                    1 => "; another IDA process is up (`rda status`; `rda close` ends one)".into(),
                    _ => format!(
                        "; {n} other IDA processes are up (`rda status`; `rda close` ends one)"
                    ),
                }
            ),
        );
    }
}

/// Ask an idle process to exit as it would after `worker.idle` seconds,
/// and wait until it has: whether it went. It stays when a command comes
/// meanwhile, or another client has the database open.
fn leave(i: &Idle, opts: &Opts) -> bool {
    let mut quick = opts.clone();
    quick.timeout = 5.0; // busy after all: another's command came
    quick.quiet = true;
    let asked = Session::attach(&Db::of_idb(i.idb.clone()), quick)
        .and_then(|s| s.call("keeper_leave", json!({}), None))
        .map(|_| worker::now());
    let Ok(asked) = asked else {
        return false;
    };
    let gone = || nexus::find(&i.idb).is_ok_and(|n| n.is_none_or(|n| n.pid != i.inst.pid));
    let t0 = Instant::now();
    while t0.elapsed() < LEAVES && !interrupt::requested() {
        if gone() {
            return true;
        }
        if worker::read(i.inst.pid).is_some_and(|r| r.stays(asked)) {
            return gone();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    gone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_is_short_for_what_a_database_takes() {
        let m = parse("MemTotal:       16000000 kB\nMemFree: 1 kB\nMemAvailable:    1500000 kB\n")
            .unwrap();
        assert_eq!(m.available, 1_500_000 * 1024);
        assert!(!m.short(400 << 20)); // a kext's: 1 GB is the reserve
        assert!(m.short(1 << 30)); // a kernelcache's
        assert!(parse("nothing").is_none());
        assert!(memory().is_some());
    }
}
