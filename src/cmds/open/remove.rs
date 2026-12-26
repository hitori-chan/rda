//! `rda rm`: databases rda made, deleted, and their aliases forgotten.

use std::path::Path;
use std::time::SystemTime;

use super::aliases::remember;
use super::claim::not_held;
use super::{map_path, saved_at, still_free, work_in};
use crate::app::App;
use crate::cmds::message;
use crate::error::{Error, Result};
use crate::store::{self, CacheKind, Db};
use crate::workspace;
use crate::{nexus, say};

/// `rda rm DB…`: databases rda made, deleted, and their aliases
/// forgotten. Each is checked before any goes: it must not be open, and
/// one with work in it (what `rda export` writes) stays unless `force`.
/// An alias whose database is gone already is forgotten; so is one whose
/// database another alias names too (unless all of them are given), and
/// the database stays.
pub fn rm(app: &App, names: &[String], force: bool) -> Result<String> {
    let mut gone: Vec<(&str, Option<Error>)> = Vec::new(); // no database, or why it isn't known
    let mut dbs: Vec<(&str, Db, Option<SystemTime>)> = Vec::new();
    let mut shared: Vec<(&str, String, Db)> = Vec::new(); // the database stays: another alias's too
    let mut twins: Vec<&str> = Vec::new(); // another name given of a database that goes
    for name in names {
        let db = match app.resolve_exact(name) {
            Ok(db) if db.exists() => db,
            r if let Some(entry) = app.ws.alias(name) => {
                // a missing file has no database here either
                let unknown = r.err().filter(|_| entry.path.exists());
                match unknown {
                    Some(Error::Interrupted) => return Err(Error::Interrupted),
                    Some(e) if !force => {
                        return Err(Error::Usage(format!(
                            "{name}'s file can't be read, so which database is its isn't known ({e}); --force forgets the name alone",
                        )));
                    }
                    unknown => gone.push((name, unknown)),
                }
                continue;
            }
            Ok(db) => {
                return Err(Error::Usage(format!(
                    "{name} has no database ({} does not exist)",
                    db.idb.display()
                )));
            }
            Err(e) => return Err(e),
        };
        if app.ws.alias(name).is_some()
            && let Some(other) = also(app, &db, names)
        {
            shared.push((name, other, db));
            continue;
        }
        if dbs.iter().any(|(_, d, _)| d.idb == db.idb) {
            twins.push(name);
            continue;
        }
        if !in_store(&db.idb) {
            return Err(Error::Usage(format!(
                "{} is not in rda's store ({}): rda deletes only the databases it made",
                db.idb.display(),
                store::root().display()
            )));
        }
        if nexus::find(&db.idb)?.is_some() {
            return Err(Error::Usage(format!(
                "{name} is open in IDA: `rda -d {} close` first",
                say::shell_word(name)
            )));
        }
        not_held(&db.idb)?;
        let seen = saved_at(&db.idb);
        if !force {
            match work_in(app, &db) {
                Ok(None) => {}
                Ok(Some(work)) => {
                    return Err(Error::Usage(format!(
                        "{name} holds work ({}): {}; --force deletes it anyway{}{}",
                        work.what,
                        work.kept_by(name),
                        others(names),
                        work.shown("\n  ")
                    )));
                }
                Err(Error::Interrupted) => return Err(Error::Interrupted),
                Err(e) => {
                    return Err(Error::Usage(format!(
                        "{name} cannot be opened to see whether it holds work ({e}); --force deletes it anyway{}",
                        others(names)
                    )));
                }
            }
        }
        dbs.push((name, db, seen));
    }
    let mut out = String::new();
    for (name, db, seen) in dbs {
        if store::base_of(&db.idb) == Some(CacheKind::Kernel) {
            say::note(
                app.cli.quiet,
                "it was the kernel alone, which this kernelcache's kext databases start from: the next one analyses the kernel again (minutes)",
            );
        }
        let input = store::input_of(&db.idb).map(|i| i.path);
        let claim = still_free(&db.idb, seen)?;
        let freed = store::remove_idb(&db.idb)?;
        drop(claim);
        let why = if force { "rda rm --force" } else { "rda rm" };
        store::log_deleted("database", &db.idb, input.as_deref(), freed, why);
        let _ = std::fs::remove_file(map_path(&db.idb));
        let kept = app.ws.alias(name).is_some() && !forget(app, name)?;
        out += &message(
            app,
            &format!(
                "removed {name} ({}, {}){}",
                db.idb.display(),
                crate::render::size_text(freed),
                if kept { SHARED } else { "" }
            ),
        );
    }
    for name in twins {
        if app.ws.alias(name).is_some() && !forget(app, name)? {
            out += &message(app, &format!("{name} has no database{SHARED}"));
        }
    }
    for (name, other, db) in shared {
        out += &message(
            app,
            &if forget(app, name)? {
                let default = app.ws.default.as_deref() == Some(name);
                if default && let Some(e) = app.ws.alias(&other) {
                    remember(app, &other, &e.clone(), workspace::Default::Set)?;
                }
                format!(
                    "forgot {name}; its database stays, as {other} names it too{} ({})",
                    if default { ", now the default" } else { "" },
                    db.idb.display()
                )
            } else {
                format!("{name}'s database stays, as {other} names it too{SHARED}")
            },
        );
    }
    for (name, unknown) in gone {
        let forgot = forget(app, name)?;
        out += &message(
            app,
            &match (unknown, forgot) {
                (Some(e), true) => format!("forgot {name}; a database it may have stays ({e})"),
                (None, true) => format!("forgot {name}: it had no database"),
                (Some(e), false) => format!("which database is {name}'s isn't known ({e}){SHARED}"),
                (None, false) => format!("{name} has no database{SHARED}"),
            },
        );
    }
    Ok(out)
}

/// Another alias of the workspace that names `db`, and isn't in `given`.
fn also(app: &App, db: &Db, given: &[String]) -> Option<String> {
    app.ws
        .dbs
        .iter()
        .filter(|(a, _)| !given.contains(a))
        .find(|(_, e)| store::locate_entry(e).is_ok_and(|d| d.idb == db.idb))
        .map(|(a, _)| a.clone())
}

/// What `rm` says of an alias the shared `.rda.toml` keeps.
const SHARED: &str = "; .rda.toml keeps its alias (rda records aliases in .rda.local.toml)";

/// Forget the alias `name` in the workspace's alias file: whether it had
/// it (a tracked `.rda.toml`'s stays).
fn forget(app: &App, name: &str) -> Result<bool> {
    workspace::remove(&app.ws.alias_file(&app.cwd), name)
}

/// The databases a failed `rm` left alone, when it named more than one.
fn others(names: &[String]) -> String {
    if names.len() < 2 {
        return String::new();
    }
    format!(
        " (nothing was deleted: `rda rm` deletes all of {} or none)",
        names.join(", ")
    )
}

fn in_store(idb: &Path) -> bool {
    idb.parent()
        .and_then(Path::parent)
        .is_some_and(|d| d == store::root())
}
