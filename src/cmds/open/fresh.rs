//! `rda open --fresh`: the database there was, aside until the new one is
//! made.

use std::path::PathBuf;

use super::free;
use super::target::Target;
use crate::app::App;
use crate::error::{Error, Result};
use crate::session::{self, Session};
use crate::store::{self, Db};
use crate::{nexus, say};

/// The folder of the database a new one is to replace.
pub(super) struct Replaced(PathBuf);

impl Replaced {
    /// Move `t`'s database aside; None if it has none.
    pub fn aside(app: &App, t: &Target) -> Result<Option<Replaced>> {
        let db = &t.db;
        if !db.exists() {
            return Ok(None);
        }
        if db.source == db.idb {
            return Err(Error::Usage(format!(
                "{} is an .i64 opened where it is: there is no input to build it from (`rda open BINARY`)",
                t.entry.path.display()
            )));
        }
        if nexus::find(&db.idb)?.is_some() {
            return Err(Error::Usage(format!(
                "{} is open in IDA: `rda -d {} close --no-save` first",
                db.idb.display(),
                app.ws
                    .alias_of(&t.entry)
                    .map_or_else(|| "DB".into(), say::shell_word)
            )));
        }
        let claim = free(&db.idb)?;
        let dir = store::move_aside(&db.idb, "replaced")?;
        drop(claim);
        say::note(
            app.cli.quiet,
            &format!(
                "the old database is in {} (delete it when done)",
                dir.display()
            ),
        );
        Ok(Some(Replaced(dir)))
    }

    /// No new database, for `why`: the old one is the database again.
    /// `btf`: with `--btf`, which fails before any pass if it is another
    /// kernel than the file's, and leaves IDA up.
    pub fn back(&self, app: &App, db: &Db, btf: bool, why: &Error) {
        if btf
            && matches!(why, Error::Remote(r) if r.code == "bad_args")
            && nexus::find(&db.idb).is_ok_and(|i| i.is_some())
        {
            let _ = app
                .opts_for(db)
                .and_then(|o| Session::connect(db, o))
                .and_then(|s| s.shutdown(false));
        }
        if let Ok(_claim) = free(&db.idb)
            && store::put_back(&db.idb, &self.0)
        {
            say::note(app.cli.quiet, "the old database is back in its place");
        }
    }
}

/// The database is new: say how the work last exported from the one before,
/// which commands name `name` too, comes back.
pub(super) fn note_replay(app: &App, db: &Db, name: &str) -> Result<()> {
    let mut o = app.opts()?;
    o.alias = Some(name.to_string());
    if let Some(r) = session::replay(db, &o) {
        say::note(app.cli.quiet, &format!("the database is new: {r}"));
    }
    Ok(())
}
