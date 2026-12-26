//! Databases: `rda open` and `rda use`; `ls` and `status` (`list`), `rm`
//! (`remove`), and a cache's database with its images (`images`).

mod claim;
mod images;
mod list;
mod remove;

use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{Value as Json, json};

use super::{message, object};
use crate::app::App;
use crate::error::{Error, Result};
use crate::session::{self, Session};
use crate::store::{self, CacheKind, Db};
use crate::workspace::{self, Entry};
use crate::{interrupt, nexus, say};

use images::images_in;

pub use claim::{free, saved_at, still_free};
pub use images::{build_images, map_hint, map_path, write_map};
pub use list::{ls, status};
pub use remove::rm;

/// `info`'s file type for a file in no format IDA knows.
const RAW: &str = "Binary file";

/// The kernel a Linux module's types go with: its file (`--btf`), and
/// what tells that build's where a database was read with it.
pub struct Kernel {
    pub path: PathBuf,
    pub crc: Option<u64>,
}

/// After the IDA process is up: wait for analysis, run the recovery passes
/// (once per database), save so the `.i64` exists on disk.
pub fn finish(
    app: &App,
    s: &Session,
    no_recover: bool,
    force: bool,
    btf: Option<&Kernel>,
) -> Result<Json> {
    let t0 = Instant::now();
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
    let analysed = t0.elapsed().as_secs_f64();
    let recovered = s.passes(
        json!({
            "force": force,
            "decline": no_recover,
            "btf": btf.map(|k| json!({"path": k.path, "crc": k.crc})),
        }),
        job.as_ref(),
    )?;
    s.save()?;
    write_map(s)?;
    Ok(json!({"analysis_seconds": (analysed * 10.0).round() / 10.0, "recovered": recovered}))
}

/// What `open` opens: FILE, a path or an alias of the workspace; without
/// it `-d`'s database, else the workspace's default. Its workspace entry
/// (a cache's images as the workspace keeps them), and the alias that
/// named it. `images`: a cache's images to load, `kind` the option that
/// named them.
fn what_to_open(
    app: &App,
    file: Option<&Path>,
    images: &[String],
    kind: CacheKind,
) -> Result<(Entry, Option<String>)> {
    let word = match (file, &app.cli.db, &app.ws.default) {
        (Some(f), _, _) => f.to_path_buf(),
        (None, Some(d), _) | (None, None, Some(d)) => std::path::PathBuf::from(d),
        (None, None, None) => {
            return Err(Error::Usage(
                "open takes FILE: a binary, an .i64, a kernelcache, a dyld shared cache, or an alias of .rda.toml"
                    .into(),
            ));
        }
    };
    let path = app.cwd.join(&word);
    let alias = word.to_str().filter(|_| !path.is_file());
    if let Some(a) = alias
        && let Some(e) = app.ws.alias(a)
    {
        if images.is_empty() {
            return Ok((e.clone(), Some(a.to_string())));
        }
        if !e.images.is_empty() {
            return Err(Error::Usage(format!(
                "{a} is a cache's images already ({}): {} names others, with the cache's path",
                e.images.join(", "),
                kind.flag()
            )));
        }
        return images_in(&e.path, images, kind).map(|i| {
            (
                Entry {
                    path: e.path.clone(),
                    images: i,
                    arch: None,
                },
                None,
            )
        });
    }
    let images = if images.is_empty() {
        Vec::new()
    } else {
        images_in(&path, images, kind)?
    };
    Ok((
        Entry {
            path,
            images,
            arch: None,
        },
        None,
    ))
}

/// Record `alias = entry` in the workspace's alias file
/// (`Workspace::alias_file`), as its default too as `default` says: the
/// file, when it changed. A `.rda.local.toml` it makes beside a tracked
/// `.rda.toml` is named in a note, until git ignores it.
pub fn remember(
    app: &App,
    alias: &str,
    entry: &Entry,
    default: workspace::Default,
) -> Result<Option<PathBuf>> {
    let same = app.ws.alias(alias) == Some(entry);
    if same && (default == workspace::Default::Keep || app.ws.default.as_deref() == Some(alias)) {
        return Ok(None);
    }
    let file = app.ws.alias_file(&app.cwd);
    let new = !file.exists();
    if same {
        workspace::set_default(&file, alias)?;
    } else if !workspace::add(&file, alias, entry, default)? {
        return Ok(None);
    }
    recorded_in(app, &file, new);
    Ok(Some(file))
}

/// `remember` a database the workspace has no alias for: the one it got,
/// and the file, when it changed.
fn remember_new(
    app: &App,
    entry: &Entry,
    default: workspace::Default,
) -> Result<(String, Option<PathBuf>)> {
    let file = app.ws.alias_file(&app.cwd);
    let new = !file.exists();
    let (alias, changed) = workspace::add_new(&file, entry, default)?;
    let first = workspace::alias_for(entry);
    if alias != first
        && let Ok(ws) = workspace::Workspace::load(file.parent().map(Path::to_path_buf))
        && let Some(e) = ws.alias(&first)
    {
        say::note(
            app.cli.quiet,
            &format!(
                "{first} names {} here, so this one is {alias} (--name {first} moves the name to it)",
                e.path.trim_prefix(&app.cwd).display()
            ),
        );
    }
    if changed {
        recorded_in(app, &file, new);
    }
    Ok((alias, changed.then_some(file)))
}

/// `file` records this workspace's aliases, `new`ly.
fn recorded_in(app: &App, file: &Path, new: bool) {
    if let Some(dir) = file.parent() {
        store::remember_workspace(dir); // its aliases work from elsewhere too
    }
    if new && file.ends_with(workspace::LOCAL) && !rda_common::git::ignores(file) {
        say::note(
            app.cli.quiet,
            &format!(
                "{} records this workspace's aliases from now on, as git tracks .rda.toml (it stays as it is): add {} to .gitignore",
                file.display(),
                workspace::LOCAL
            ),
        );
    }
}

/// IDA's switches for a raw image: `-p` its processor, `-b` its address in
/// 16-byte paragraphs.
#[must_use]
pub fn raw_switches(processor: Option<&str>, base: Option<u64>) -> Vec<String> {
    processor
        .map(|p| format!("-p{p}"))
        .into_iter()
        .chain(base.map(|b| format!("-b{:X}", b / 16)))
        .collect()
}

/// The alias `open` records in the workspace.
#[derive(Debug, Clone, Copy)]
pub enum Alias<'a> {
    /// The one the file or the kexts have, else one from their name.
    Auto,
    /// `--name`'s.
    Named(&'a str),
    /// None (`--no-alias`): `.rda.toml` is left as it is, and the database
    /// is named by its path.
    Unrecorded,
}

/// `rda open`: `kexts` (`--kext`) or `images` (`--image`), a cache's
/// images to load; `load`: a raw image's switches (`raw_switches`).
#[allow(clippy::too_many_arguments)]
pub fn open(
    app: &App,
    file: Option<&Path>,
    kexts: &[String],
    images: &[String],
    arch: Option<&str>,
    load: &[String],
    btf: Option<&Path>,
    record: Alias,
    no_recover: bool,
    force: bool,
    fresh: bool,
) -> Result<String> {
    let t0 = Instant::now();
    let btf = btf
        .map(|p| match std::fs::canonicalize(p) {
            Ok(p) if p.to_str().is_none() => Err(Error::Usage(format!(
                "--btf {}: a path that isn't UTF-8",
                p.display()
            ))),
            Ok(path) => Ok(Kernel { path, crc: None }),
            Err(e) => Err(Error::Usage(format!("--btf {}: {e}", p.display()))),
        })
        .transpose()?;
    let (names, kind) = if images.is_empty() {
        (kexts, CacheKind::Kernel)
    } else {
        (images, CacheKind::Dyld)
    };
    let (mut entry, mut named) = what_to_open(app, file, names, kind)?;
    let slices = if entry.images.is_empty() && entry.path.is_file() {
        crate::fat::read(&entry.path)?
    } else {
        None
    };
    if let Some(a) = arch {
        match &slices {
            Some(s) => {
                let picked = crate::fat::find(s, a, &entry.path)?.arch.clone();
                if entry.arch.as_deref() != Some(picked.as_str()) {
                    named = None; // the alias named the file, or another slice
                }
                entry.arch = Some(picked);
            }
            // a thin Mach-O of that architecture is what was asked for
            None if crate::fat::thin_arch(&entry.path)
                .is_some_and(|t| t.eq_ignore_ascii_case(a)) => {}
            None => {
                return Err(Error::Usage(format!(
                    "{} is not a fat Mach-O{}: --arch picks one of a fat file's slices",
                    entry.path.display(),
                    crate::fat::thin_arch(&entry.path)
                        .map_or_else(String::new, |t| format!(" (it is {t} alone)"))
                )));
            }
        }
    }
    let shown = entry.path.display().to_string();
    let db = store::locate_entry(&entry)?;
    if !load.is_empty() && !fresh && db.exists() {
        return Err(Error::Usage(format!(
            "{shown} has a database already: --processor and --base say how to read the file for a new one (--fresh builds it again)"
        )));
    }
    let new = fresh || !db.exists();
    if !load.is_empty()
        && !fresh
        && let Some(i) = nexus::find(&db.idb)?
        && !crate::worker::started_with(&i, load)
    {
        // its first open goes on (one that ran out of time), reading it another way
        return Err(Error::Usage(format!(
            "IDA has {shown} open already, not as --processor and --base say: `rda -d {} close --no-save` first",
            say::shell_word(&entry.path.trim_prefix(&app.cwd).display().to_string())
        )));
    }
    let mut replaced: Option<PathBuf> = None; // the old database's folder
    if fresh && db.exists() {
        if db.source == db.idb {
            return Err(Error::Usage(format!(
                "{shown} is an .i64 opened where it is: there is no input to build it from (`rda open BINARY`)"
            )));
        }
        if nexus::find(&db.idb)?.is_some() {
            return Err(Error::Usage(format!(
                "{} is open in IDA: `rda -d {} close --no-save` first",
                db.idb.display(),
                app.ws
                    .alias_of(&entry)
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
        replaced = Some(dir);
    }

    let made = if db.unbuilt() {
        build_images(app, &db, no_recover, true).map(|s| (s, json!({})))
    } else {
        app.opts_for(&db)
            .and_then(|mut o| {
                o.load = load.to_vec();
                Session::connect(&db, o)
            })
            .and_then(|mut s| {
                s.stays = true;
                finish(app, &s, no_recover, force, btf.as_ref()).map(|done| (s, done))
            })
    };
    let (s, done) = match made {
        Ok(m) => m,
        Err(e) => {
            // `--btf` names another kernel than the file's: no pass has run
            if replaced.is_some()
                && btf.is_some()
                && matches!(&e, Error::Remote(r) if r.code == "bad_args")
                && nexus::find(&db.idb).is_ok_and(|i| i.is_some())
            {
                let _ = app
                    .opts_for(&db)
                    .and_then(|o| Session::connect(&db, o))
                    .and_then(|s| s.shutdown(false));
            }
            // no new database: the old one is the database again
            if let Some(dir) = &replaced
                && let Ok(_claim) = free(&db.idb)
                && store::put_back(&db.idb, dir)
            {
                say::note(app.cli.quiet, "the old database is back in its place");
            }
            return Err(e);
        }
    };
    let info = s.call("info", json!({"shown": true}), None)?.value["data"].clone();
    store::mark_used(&db.idb);

    // The workspace remembers it by an alias. It becomes the default only
    // when there is none: a default someone chose stays, so commands
    // without -d never move to a database opened for a look (or to
    // another build with the same names, whose answers would look right).
    // An .i64 opened where it is, unnamed, gets none: its path names it,
    // and a private copy for one task stays out of a shared .rda.toml.
    // With --no-alias nothing is written (a task that may change no
    // file): the alias it has already, else its path. A .rda.toml git
    // tracks stays as it is: .rda.local.toml takes the alias.
    let known = named.or_else(|| app.ws.alias_of(&entry).map(str::to_string));
    let default = if app.ws.default.is_none() {
        workspace::Default::IfNone
    } else {
        workspace::Default::Keep
    };
    let (alias, recorded) = match (record, known) {
        (Alias::Named(n), _) => (Some(n.to_string()), remember(app, n, &entry, default)?),
        (Alias::Auto, Some(a)) => {
            let file = remember(app, &a, &entry, default)?;
            (Some(a), file)
        }
        (Alias::Auto, None) if db.source != db.idb => {
            let (a, file) = remember_new(app, &entry, default)?;
            (Some(a), file)
        }
        (Alias::Unrecorded | Alias::Auto, known) => (known, None),
    };
    let default = match &recorded {
        Some(f) => workspace::Workspace::load(f.parent().map(Path::to_path_buf))
            .ok()
            .and_then(|w| w.default),
        None => app.ws.default.clone(),
    };
    // without an alias, the path -d takes: the file's, or for a cache's
    // images their database's (no other path names them)
    let picked = alias.clone().unwrap_or_else(|| {
        let p = if entry.images.is_empty() {
            entry.path.trim_prefix(&app.cwd)
        } else {
            &db.idb
        };
        p.display().to_string()
    });
    let word = say::shell_word(&picked);
    match &default {
        Some(d) if *d != picked => say::note(
            app.cli.quiet,
            &match (&alias, record) {
                (Some(_), _) => format!(
                    "the default database stays {d}: -d {word} picks this one for a command, `rda use {word}` makes it the default"
                ),
                (None, Alias::Unrecorded) => format!(
                    "the default database stays {d}: -d {word} picks this one for a command"
                ),
                (None, _) => format!(
                    "the default database stays {d}: -d {word} picks this one for a command (--name NAME gives it an alias)"
                ),
            },
        ),
        _ => {}
    }
    let alias = picked;
    if replaced.is_some() {
        let mut o = app.opts()?;
        o.alias = Some(alias.clone());
        if let Some(r) = session::replay(&db, &o) {
            say::note(app.cli.quiet, &format!("the database is new: {r}"));
        }
    }

    let mut row = serde_json::Map::new();
    row.insert("database".into(), json!(alias));
    if default.as_deref() == Some(alias.as_str()) {
        row.insert("default".into(), json!(true));
    }
    // what this open wrote: a line to commit, or to take back
    if let Some(f) = &recorded {
        row.insert("recorded".into(), json!(f.display().to_string()));
    }
    row.insert("input".into(), json!(db.input.display().to_string()));
    if let Some(sl) = &db.slice {
        row.insert("arch".into(), json!(sl.arch));
    }
    row.insert("idb".into(), json!(db.idb.display().to_string()));
    for k in [
        "sha256",
        "processor",
        "file_type",
        "functions",
        "segments",
        "images",
    ] {
        if let Some(v) = info.get(k) {
            row.insert(k.into(), v.clone());
        }
    }
    // what the recovery passes found, as they say it (`rda info` has all of it)
    for kv in info
        .get("shown")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(k), Some(v)) = (kv.get(0).and_then(Json::as_str), kv.get(1)) {
            row.insert(k.into(), v.clone());
        }
    }
    let rec = info.get("recovered").or_else(|| done.get("recovered")); // every pass's, not this run's
    if let Some(r) = rec.filter(|r| !r.is_null()) {
        let n = |k: &str| r.get(k).and_then(Json::as_u64).unwrap_or(0);
        // a kext's, still unnamed (`sym copy` names them)
        let kext = info
            .get("file_type")
            .and_then(Json::as_str)
            .is_some_and(|t| t.contains("KEXT_BUNDLE"));
        let out = if kext && n("extern_targets") > 0 && db.cache.is_none() {
            s.call("sym_ext", json!({}), None)?.value["data"]["addresses"]
                .as_array()
                .map_or(0, Vec::len)
        } else {
            0
        };
        if out > 0 {
            say::note(
                app.cli.quiet,
                &format!(
                    "it uses {out} addresses in other images (the kernel's, other kexts'), unnamed here (ext_…): \
                     `rda -d {} sym copy KC` names them from the kernelcache file, or a database of it",
                    say::shell_word(&alias)
                ),
            );
        }
    }
    let is = |k: &str| info.get(k).and_then(Json::as_str).unwrap_or_default();
    if new && load.is_empty() && is("file_type") == RAW {
        let word = say::shell_word(&entry.path.trim_prefix(&app.cwd).display().to_string());
        say::note(
            app.cli.quiet,
            &format!(
                "IDA knows no format in {shown}: it read raw bytes as {} code at {}. For a firmware image, name both: `rda open {word} --fresh --processor arm:ARMv7-M --base 0x8000000`",
                is("processor"),
                is("min_address"),
            ),
        );
    }
    if let (None, Some(sl)) = (&entry.arch, &slices)
        && sl.len() > 1
    {
        // IDA took the first slice without a word about the others
        let word = say::shell_word(&entry.path.trim_prefix(&app.cwd).display().to_string());
        let other = &sl[1].arch;
        say::note(
            app.cli.quiet,
            &format!(
                "{shown} is a fat Mach-O of {}: IDA opened {}, the first; `rda open {word} --arch {other}` opens {other} (alias {})",
                crate::fat::names(sl),
                sl[0].arch,
                workspace::alias_for(&Entry {
                    arch: Some(other.clone()),
                    ..entry.clone()
                })
            ),
        );
    }
    row.insert(
        "seconds".into(),
        json!((t0.elapsed().as_secs_f64() * 10.0).round() / 10.0),
    );
    object(app, &Json::Object(row))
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

pub fn use_db(app: &App, db: Option<&str>) -> Result<String> {
    let Some(name) = db else {
        return Ok(match &app.ws.default {
            Some(d) => format!("{d}\n"),
            None => message(app, "no default database: `rda use DB` or `rda open FILE`"),
        });
    };
    if let Some(e) = app.ws.alias(name) {
        remember(app, name, &e.clone(), workspace::Default::Set)?;
        return Ok(message(app, &format!("default database: {name}")));
    }
    let db = app.resolve_exact(name)?;
    let entry = Entry::file(db.input.clone());
    let alias = app
        .ws
        .alias_of(&entry)
        .map_or_else(|| app.ws.free_alias(&entry), str::to_string);
    remember(app, &alias, &entry, workspace::Default::Set)?;
    Ok(message(
        app,
        &format!("default database: {alias} ({})", db.input.display()),
    ))
}
