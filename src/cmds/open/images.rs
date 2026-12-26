//! A database of a cache's images: each loaded in turn, in one IDA process;
//! and the map of the others, for an address that is in none of them.

use std::path::Path;

use serde_json::{Value as Json, json};

use super::claim::build_lock;
use super::{finish, free, work_in};
use crate::app::App;
use crate::error::{Error, Result};
use crate::session::{self, Session};
use crate::store::{self, CacheKind, Db};
use crate::{interrupt, nexus, say};

/// A cache's database with images: a copy of its base database (made
/// first if there is none: a kernelcache's kernel is analysed once per
/// kernelcache, a dyld shared cache's header read in seconds), the images
/// loaded into it, analysed, and the recovery passes run over all of it.
/// `keep`: what is loaded stays when SIGTERM stops the rest; not in a
/// database made for one command.
pub fn build_images(app: &App, db: &Db, no_recover: bool, keep: bool) -> Result<Session> {
    let cache = db
        .cache
        .as_ref()
        .ok_or_else(|| Error::Other("not a kernelcache or a dyld shared cache".into()))?;
    // a kext with the kexts it links against; a dyld shared cache's image
    // alone: IDA loads the stubs, GOTs and libobjc parts it uses
    let set = match cache.kind {
        CacheKind::Kernel => crate::kc::read(&db.input)?
            .ok_or_else(|| Error::Usage(format!("{} is not a kernelcache", db.input.display())))?
            .set(&cache.images)?,
        CacheKind::Dyld => cache.images.clone(),
    };
    // One build at a time: another command naming this database while it
    // is built would build it again over the same files.
    let _building = build_lock(&db.idb)?;
    let mut base = db.clone();
    base.idb.clone_from(&cache.base);
    if let Some(c) = base.cache.as_mut() {
        c.images.clear();
    }
    load_images(app, db, &base, &set, no_recover, keep)
}

/// `db`: a copy of `base` (made first if missing) with the images `set`.
fn load_images(
    app: &App,
    db: &Db,
    base: &Db,
    set: &[String],
    no_recover: bool,
    keep: bool,
) -> Result<Session> {
    let quiet = app.cli.quiet;
    let kind = db.cache.as_ref().map_or(CacheKind::Kernel, |c| c.kind);
    if kind == CacheKind::Dyld {
        store::prepare(base)?; // the links to its subcaches, which IDA reads the images from
        // an earlier rda's, 12 times as large; one in use (IDA's own window
        // has no record), or with someone's work, serves as it is
        if crate::dsc::before_stand_in(&base.idb)
            && nexus::find(&base.idb)?.is_none()
            && !store::held(&base.idb)
            && match work_in(app, base) {
                Err(Error::Interrupted) => return Err(Error::Interrupted),
                r => matches!(r, Ok(None)),
            }
        {
            let claim = free(&base.idb)?;
            let dir = store::move_aside(&base.idb, "replaced")?;
            drop(claim);
            say::note(
                quiet,
                &format!(
                    "making the cache header's database again, without what no image needs (the old one is in {})",
                    dir.display()
                ),
            );
        }
    }
    if base.exists() {
        if nexus::find(&base.idb)?.is_some() {
            Session::connect(base, app.opts()?)?.save()?; // the copy gets what is on disk
        }
    } else {
        if kind == CacheKind::Kernel {
            say::note(
                quiet,
                &format!(
                    "analysing the kernel alone first (once per kernelcache: minutes), then {} kexts",
                    set.len()
                ),
            );
        }
        let s = Session::connect(base, app.opts()?)?;
        s.wait_analysis()?;
        s.save()?;
        s.shutdown(true)?;
    }
    if nexus::find(&db.idb)?.is_some() {
        // an IDA process serving a database someone deleted: stop it, or
        // the next command would get its old contents
        Session::connect(db, app.opts_for(db)?)?.shutdown(false)?;
    }
    if db.idb.is_file() {
        // a build that was killed: half a database, unless someone went on with it
        let claim = free(&db.idb)?;
        let dir = store::move_aside(&db.idb, "replaced")?;
        drop(claim);
        say::note(
            quiet,
            &format!(
                "the last build of {} did not finish: building it again (what it left is in {})",
                db.idb.display(),
                dir.display()
            ),
        );
    }
    let tmp = db.idb.with_extension("i64.copying");
    std::fs::copy(&base.idb, &tmp)
        .map_err(|e| Error::Other(format!("copy {}: {e}", base.idb.display())))?;
    std::fs::rename(&tmp, &db.idb)
        .map_err(|e| Error::Other(format!("{}: {e}", db.idb.display())))?;
    let opts = app.opts_for(db)?;
    let kept = std::cell::Cell::new(false);
    let built = Session::connect(db, opts.clone()).and_then(|s| {
        say::note(quiet, &format!("loading {}", set.join(", ")));
        match kind {
            CacheKind::Kernel => {
                s.call("kc_load", json!({"kexts": set}), Some(s.opts.open_timeout))
            }
            CacheKind::Dyld => s.call(
                "dsc_load",
                json!({"images": set}),
                Some(s.opts.open_timeout),
            ),
        }?;
        let done = s
            .wait_analysis()
            .and_then(|()| finish(app, &s, no_recover, true, None));
        match done {
            Ok(_) => Ok(s),
            // loaded, and analysed for minutes: that stays, and what is
            // left of the analysis and the passes goes on from there, after
            // SIGTERM (`timeout`) too, but not after a Ctrl-C
            Err(e) if keep && (!interrupt::requested() || interrupt::terminated()) => {
                let terminated = interrupt::terminated();
                if terminated {
                    interrupt::handled(); // the save runs
                }
                if s.save().is_ok() {
                    kept.set(true);
                    if terminated {
                        s.leave_passes();
                    }
                }
                Err(e)
            }
            Err(e) => Err(e),
        }
    });
    if kept.get() {
        say::note(
            quiet,
            "the images are loaded and the database is saved: `rda open` with the same images goes on from there",
        );
    } else if built.is_err() {
        // half a database: its IDA process goes, unsaved (after a Ctrl-C
        // too), then its file, and the next command builds it again
        interrupt::handled();
        drop(session::close_force(db, &opts, false));
        let _ = std::fs::remove_file(&db.idb);
    }
    built
}

/// The images `names` names in the cache at `path`, as the workspace keeps
/// them: a kext by bundle id, a dyld shared cache's image by install path.
pub(super) fn images_in(path: &Path, names: &[String], kind: CacheKind) -> Result<Vec<String>> {
    let is = CacheKind::of(path).map(|(k, _)| k);
    if is != Some(kind) {
        let other = match is {
            Some(k) => format!(": it is a {}, whose images {} names", k.what(), k.flag()),
            None => String::new(),
        };
        return Err(Error::Usage(format!(
            "{} is not a {}{other}",
            path.display(),
            kind.what()
        )));
    }
    match kind {
        CacheKind::Kernel => {
            let cache = crate::kc::read(path)?
                .ok_or_else(|| Error::Usage(format!("{} is not a kernelcache", path.display())))?;
            names
                .iter()
                .map(|k| cache.find(k).map(|x| x.bundle.clone()))
                .collect()
        }
        CacheKind::Dyld => {
            let cache = crate::dsc::read(path)?.ok_or_else(|| {
                Error::Usage(format!("{} is not a dyld shared cache", path.display()))
            })?;
            names
                .iter()
                .map(|n| cache.find(n).map(str::to_string))
                .collect()
        }
    }
}

/// The database's segments, kept beside rda's other caches: an address
/// another database of the workspace holds gets a hint (`map_hint`).
pub fn write_map(s: &Session) -> Result<()> {
    let r = s.call("mem_map", json!({}), None)?;
    let rows = r.value.get("rows").cloned().unwrap_or(Json::Null);
    let path = map_path(&s.db.idb);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&path, rows.to_string());
    Ok(())
}

pub fn map_path(idb: &Path) -> std::path::PathBuf {
    crate::pkg::cache_dir()
        .join("maps")
        .join(format!("{}.json", nexus::idb_key(idb)))
}

/// Where `address` is, when not in `current`: another workspace database
/// that maps it, by alias (and its image).
#[must_use]
pub fn map_hint(app: &App, current: &Path, address: u64) -> Option<String> {
    for (alias, e) in &app.ws.dbs {
        let Ok(db) = store::locate_entry(e) else {
            continue;
        };
        if db.idb == current {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(map_path(&db.idb)) else {
            continue;
        };
        let Ok(Json::Array(rows)) = serde_json::from_str::<Json>(&text) else {
            continue;
        };
        let hex = |r: &Json, k: &str| {
            r.get(k)
                .and_then(Json::as_str)
                .and_then(|s| u64::from_str_radix(s, 16).ok())
        };
        // an extern segment holds no image's bytes: imports, or the other
        // images' addresses the database calls (EXTERN_CALLS)
        for r in rows.iter().filter(|r| r["class"] != "XTRN") {
            if let (Some(a), Some(b)) = (hex(r, "start"), hex(r, "end"))
                && (a..=b).contains(&address)
            {
                let image = r
                    .get("image")
                    .and_then(Json::as_str)
                    .map_or_else(String::new, |i| format!(", {i}"));
                let d = say::shell_word(alias);
                return Some(format!("it is in {alias}{image}: rda -d {d} …"));
            }
        }
    }
    None
}
