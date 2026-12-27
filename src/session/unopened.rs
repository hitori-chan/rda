//! A database that didn't open: what the error says, and the save before it
//! put back.

use std::time::SystemTime;

use super::{Opts, open_command, replay};
use crate::error::{Error, Result};
use crate::idacheck;
use crate::nexus;
use crate::store::{self, Db};

/// Why a worker could not open `db`.
pub(super) enum Unopened {
    /// IDA cannot read the save: what a copy of it says.
    Damaged(idacheck::Check),
    Other(Error),
}

/// A worker that could not open `db`: another IDA holds it, or IDA cannot
/// read the save. ida-nexus says only "Failed to open database"; IDA's own
/// log, from opening a copy, says why.
pub(super) fn unopened(e: Error, db: &Db, opts: &Opts, fresh: bool, since: SystemTime) -> Unopened {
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

pub(super) fn open_failed(e: Error, db: &Db, opts: &Opts, fresh: bool, since: SystemTime) -> Error {
    match unopened(e, db, opts, fresh, since) {
        Unopened::Damaged(c) => damaged(db, opts, &c),
        Unopened::Other(e) => e,
    }
}

/// A save IDA cannot open, the one before it kept (`<idb>.prev`: a worker
/// keeps the save it opened before it saves on its idle exit, a save
/// nothing checks): the damaged one goes aside and the previous one back.
/// The note saying so, with the changes the process listed (`left`); None:
/// no previous save, or IDA cannot open it either.
pub(super) fn restore_previous(
    db: &Db,
    opts: &Opts,
    c: &idacheck::Check,
    left: Option<&store::Unsaved>,
) -> Result<Option<String>> {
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
    let lost = left.and_then(|u| u.told(&db.idb));
    let lost = lost.map_or_else(String::new, |l| format!(": {l}"));
    Ok(Some(format!(
        "IDA cannot open {}'s last save ({bad}: {}), now in {}; the save before it ({good}) is back in place, and what changed between the two is lost{lost}{replay}",
        opts.alias
            .as_deref()
            .map_or_else(|| db.idb.display().to_string(), str::to_string),
        c.summary(),
        dir.display()
    )))
}

/// The error for a save IDA cannot open: what IDA said, and how to build
/// the database again.
pub(super) fn damaged(db: &Db, opts: &Opts, c: &idacheck::Check) -> Error {
    Error::Ida(format!(
        "IDA cannot open {} ({}): the saved database is damaged; {}",
        db.idb.display(),
        c.summary(),
        build_again(db, opts)
    ))
}

/// How to build a damaged database again, and replay the work.
pub(super) fn build_again(db: &Db, opts: &Opts) -> String {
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
