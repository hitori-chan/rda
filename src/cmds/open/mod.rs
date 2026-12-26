//! Databases: `rda open` (what it opens: `target`; over an old database:
//! `fresh`; its answer: `shown`) and `rda use` (`aliases`); `ls` and
//! `status` (`list`), `rm` (`remove`), and a cache's database with its
//! images (`images`).

mod aliases;
mod claim;
mod fresh;
mod images;
mod list;
mod remove;
mod shown;
mod target;

use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{Value as Json, json};

use super::{message, object};
use crate::app::App;
use crate::cli::OpenArgs;
use crate::error::{Error, Result};
use crate::session::{self, Session};
use crate::store::{self, Db};
use crate::{interrupt, say};

use fresh::Replaced;
use target::Target;

pub use aliases::use_db;
pub use claim::{free, saved_at, still_free};
pub use images::{build_images, map_hint, map_path, write_map};
pub use list::{ls, status};
pub use remove::rm;

/// The kernel a Linux module's types go with: its file (`--btf`), and
/// what tells that build's where a database was read with it.
pub struct Kernel {
    pub path: PathBuf,
    pub crc: Option<u64>,
}

impl Kernel {
    /// `--btf`'s file.
    fn at(p: &Path) -> Result<Kernel> {
        match std::fs::canonicalize(p) {
            Ok(path) if path.to_str().is_none() => Err(Error::Usage(format!(
                "--btf {}: a path that isn't UTF-8",
                path.display()
            ))),
            Ok(path) => Ok(Kernel { path, crc: None }),
            Err(e) => Err(Error::Usage(format!("--btf {}: {e}", p.display()))),
        }
    }
}

/// `rda open`.
pub fn open(app: &App, a: &OpenArgs) -> Result<String> {
    let t0 = Instant::now();
    let btf = a.btf.as_deref().map(Kernel::at).transpose()?;
    let t = Target::of(app, a)?;
    let load = target::raw_switches(a);
    let there = t.db.exists();
    let old = if a.fresh {
        Replaced::aside(app, &t)?
    } else {
        t.takes(app, &load)?;
        None
    };
    let s = make(app, a, &t.db, &load, btf.as_ref()).inspect_err(|e| {
        if let Some(old) = &old {
            old.back(app, &t.db, btf.is_some(), e);
        }
    })?;
    let info = s.call("info", json!({"shown": true}), None)?.value["data"].take();
    store::mark_used(&t.db.idb);

    let called = aliases::record(app, a, &t)?;
    if old.is_some() {
        fresh::note_replay(app, &t.db, &called.name)?;
    }
    let mut row = shown::row(&t, &called, &info);
    shown::note_unnamed(app, &s, &t, &called, &info)?;
    if load.is_empty() && (a.fresh || !there) {
        shown::note_raw(app, &t, &info);
    }
    shown::note_slices(app, &t);
    let seconds = (t0.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    row.insert("seconds".into(), json!(seconds));
    object(app, &Json::Object(row))
}

/// IDA with the database `open` was asked for: made if there is none,
/// analysed, the recovery passes run, and saved.
fn make(
    app: &App,
    a: &OpenArgs,
    db: &Db,
    load: &[String],
    btf: Option<&Kernel>,
) -> Result<Session> {
    if db.unbuilt() {
        return build_images(app, db, a.no_recover, true);
    }
    let mut opts = app.opts_for(db)?;
    opts.load = load.to_vec();
    let mut s = Session::connect(db, opts)?;
    s.stays = true;
    finish(app, &s, a.no_recover, a.recover, btf)?;
    Ok(s)
}

/// After the IDA process is up: wait for analysis, run the recovery passes
/// (once per database), save so the `.i64` exists on disk.
pub fn finish(
    app: &App,
    s: &Session,
    no_recover: bool,
    force: bool,
    btf: Option<&Kernel>,
) -> Result<()> {
    let job = if no_recover {
        crate::background::stop(&s.db.idb, Some("recover")); // what this declines
        None
    } else {
        s.await_passes()?
    };
    say::note(
        app.cli.quiet || !s.spawned || s.db.idb.is_file(),
        "waiting for IDA's analysis",
    );
    s.wait_analysis()?;
    s.passes(
        json!({
            "force": force,
            "decline": no_recover,
            "btf": btf.map(|k| json!({"path": k.path, "crc": k.crc})),
        }),
        job.as_ref(),
    )?;
    s.save()?;
    write_map(s)
}

/// The work a closed database holds (what `rda export` writes): `3 names,
/// 1 comments`, or None. An IDA process opens it to count, and goes.
pub fn work_in(app: &App, db: &Db) -> Result<Option<super::exported::Work>> {
    let mut opts = app.opts_for(db)?;
    opts.quiet = true; // its notes (passes due, analysis) are not the command's
    let r = Session::connect(db, opts.clone()).map(|s| {
        let r = super::images::of(app, &s)
            .and_then(|images| s.call("export", json!({"images": images}), None));
        if !interrupt::requested() {
            drop(s.shutdown(false));
        }
        r
    });
    if interrupt::requested() || matches!(r, Err(Error::Interrupted) | Ok(Err(Error::Interrupted)))
    {
        // Ctrl-C: the command stops, and the IDA process this look started
        // (the database was not open) goes, unsaved
        interrupt::handled();
        drop(session::close_force(db, &opts, false));
        return Err(Error::Interrupted);
    }
    Ok(super::exported::work(&r??.value))
}
