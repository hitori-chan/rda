//! Databases: `open`, `ls`, `use`, `status`, and building a cache's
//! database with images (a kernelcache's kexts, a dyld shared cache's
//! libraries).

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use serde_json::{Value as Json, json};

use super::{list_local, message, object};
use crate::app::App;
use crate::cli::QueryOpts;
use crate::error::{Error, Result};
use crate::session::{self, Session};
use crate::store::{self, CacheKind, Db};
use crate::workspace::{self, Entry};
use crate::{interrupt, nexus};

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
    session::note(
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
            session::note(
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
            session::note(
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
        session::note(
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
        session::note(quiet, &format!("loading {}", set.join(", ")));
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
        session::note(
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

/// The images `names` names in the cache at `path`, as the workspace keeps
/// them: a kext by bundle id, a dyld shared cache's image by install path.
fn images_in(path: &Path, names: &[String], kind: CacheKind) -> Result<Vec<String>> {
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
        session::note(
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
        session::note(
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
            session::shell_word(&entry.path.trim_prefix(&app.cwd).display().to_string())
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
                    .map_or_else(|| "DB".into(), session::shell_word)
            )));
        }
        let claim = free(&db.idb)?;
        let dir = store::move_aside(&db.idb, "replaced")?;
        drop(claim);
        session::note(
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
                session::note(app.cli.quiet, "the old database is back in its place");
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
    let word = session::shell_word(&picked);
    match &default {
        Some(d) if *d != picked => session::note(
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
            session::note(app.cli.quiet, &format!("the database is new: {r}"));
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
            session::note(
                app.cli.quiet,
                &format!(
                    "it uses {out} addresses in other images (the kernel's, other kexts'), unnamed here (ext_…): \
                     `rda -d {} sym copy KC` names them from the kernelcache file, or a database of it",
                    session::shell_word(&alias)
                ),
            );
        }
    }
    let is = |k: &str| info.get(k).and_then(Json::as_str).unwrap_or_default();
    if new && load.is_empty() && is("file_type") == RAW {
        let word = session::shell_word(&entry.path.trim_prefix(&app.cwd).display().to_string());
        session::note(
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
        let word = session::shell_word(&entry.path.trim_prefix(&app.cwd).display().to_string());
        let other = &sl[1].arch;
        session::note(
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

/// The claim to move or delete a database's files, refused while an IDA
/// process has it open or another rda is opening it.
pub fn free(idb: &Path) -> Result<nexus::Claim> {
    let Some(claim) = nexus::try_claim(idb)? else {
        return Err(Error::Usage(format!(
            "another rda is opening {}: try again once it has",
            idb.display()
        )));
    };
    if nexus::find(idb)?.is_some() {
        return Err(Error::Usage(format!(
            "{} is open in IDA: close it first",
            idb.display()
        )));
    }
    not_held(idb)?;
    Ok(claim)
}

/// The claim to delete a database that was looked into: [`free`], refused
/// also if another command has saved it since (`seen`: [`saved_at`] then).
pub fn still_free(idb: &Path, seen: Option<SystemTime>) -> Result<nexus::Claim> {
    let claim = free(idb)?;
    if saved_at(idb) != seen {
        return Err(Error::Usage(format!(
            "another command has saved {} since rda looked into it: try again",
            idb.display()
        )));
    }
    Ok(claim)
}

/// When a database was last saved.
#[must_use]
pub fn saved_at(idb: &Path) -> Option<SystemTime> {
    std::fs::metadata(idb).and_then(|m| m.modified()).ok()
}

/// Refuse to move or delete a database an IDA process rda can't reach has
/// open (a GUI, another tool's: its lock is on the unpacked files).
fn not_held(idb: &Path) -> Result<()> {
    if store::held(idb) {
        return Err(Error::Usage(format!(
            "an IDA process that rda can't reach has {} open: close it there first",
            idb.display()
        )));
    }
    Ok(())
}

/// An exclusive lock on building a database: its file goes with it.
struct BuildLock {
    _file: std::fs::File,
    path: std::path::PathBuf,
}

impl Drop for BuildLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path); // before the lock is released
    }
}

/// An exclusive lock on building `idb`, held while the guard lives.
fn build_lock(idb: &Path) -> Result<BuildLock> {
    let path = idb.with_extension("i64.building");
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    // released when `f` drops
    match f.try_lock() {
        Ok(()) => {
            // what tells a killed build's file (`Db::unbuilt`)
            std::fs::write(&path, "unfinished\n")
                .map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
            Ok(BuildLock { _file: f, path })
        }
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::Usage(format!(
            "{} is being built by another rda (a cache's first build takes minutes): wait for it",
            idb.display()
        ))),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(Error::Other(format!("{}: {e}", path.display())))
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
                let d = session::shell_word(alias);
                return Some(format!("it is in {alias}{image}: rda -d {d} …"));
            }
        }
    }
    None
}

pub fn ls(app: &App, all: bool, check: bool, q: &QueryOpts) -> Result<String> {
    let live = nexus::instances();
    let opts = app.opts()?;
    let mut rows = Vec::new();
    let mut listed = Vec::new();
    // its size, when it was last written, what rda set aside beside it,
    // whether IDA can open the save (`check`), and its IDA process
    let state = |r: &mut serde_json::Map<String, Json>, idb: &Path| {
        if let Ok(m) = std::fs::metadata(idb) {
            r.insert("idb".into(), json!(idb.display().to_string()));
            r.insert("size".into(), json!(m.len()));
            if let Ok(t) = m.modified() {
                r.insert("saved".into(), json!(crate::render::local_time(t)));
            }
            let prev = store::prev_bytes(idb);
            if prev > 0 {
                r.insert("prev".into(), json!(prev));
            }
            let aside = store::aside(idb).len();
            if aside > 0 {
                r.insert("aside".into(), json!(aside));
            }
            if let Some(input) = store::input_of(idb) {
                r.entry("path")
                    .or_insert_with(|| json!(input.path.display().to_string()));
                if input.gone {
                    r.insert("gone".into(), json!(true));
                }
            }
            match store::base_of(idb) {
                Some(CacheKind::Kernel) => drop(r.insert("kernel".into(), json!(true))),
                Some(CacheKind::Dyld) => drop(r.insert("header".into(), json!(true))),
                None => {}
            }
            if check {
                session::note(app.cli.quiet, &format!("checking {}", idb.display()));
                let c = crate::idacheck::check(idb, &opts.nexus, opts.spawn_wait);
                r.insert(
                    "check".into(),
                    json!(match c {
                        Ok(c) if c.ok() => "ok".to_string(),
                        Ok(c) => format!("damaged: {}", c.summary()),
                        Err(Error::Interrupted) => return Err(Error::Interrupted),
                        Err(e) => format!("not checked: {e}"),
                    }),
                );
            }
        }
        let key = nexus::idb_key(idb);
        if let Some(i) = live.iter().find(|i| i.idb_key == key) {
            r.insert("open".into(), json!(true));
            r.insert("pid".into(), json!(i.pid));
            if i.backend == "gui" {
                r.insert("gui".into(), json!(true));
            }
        }
        Ok(())
    };
    // paths as .rda.toml writes them: from its directory
    let home = app.ws.dir.as_deref();
    for (alias, e) in &app.ws.dbs {
        let mut r = serde_json::Map::new();
        r.insert("database".into(), json!(alias));
        let path = home
            .and_then(|h| e.path.strip_prefix(h).ok())
            .unwrap_or(&e.path);
        r.insert("path".into(), json!(path.display().to_string()));
        if let Some(a) = &e.arch {
            r.insert("arch".into(), json!(a));
        }
        if let Ok(db) = store::locate_entry(e) {
            let key = match db.cache.as_ref().map(|c| c.kind) {
                Some(CacheKind::Dyld) => "images",
                _ => "kexts",
            };
            if !e.images.is_empty() {
                r.insert(key.into(), json!(e.images));
            }
            state(&mut r, &db.idb)?;
            listed.push(db.idb);
        } else {
            r.insert("missing".into(), json!(true));
        }
        if app.ws.default.as_deref() == Some(alias.as_str()) {
            r.insert("default".into(), json!(true));
        }
        rows.push(Json::Object(r));
    }
    if all {
        // the store's other databases: other workspaces', kernels'
        for idb in store::all() {
            if !listed.contains(&idb) {
                let mut r = serde_json::Map::new();
                state(&mut r, &idb)?;
                rows.push(Json::Object(r));
            }
        }
    }
    if all && !app.cli.quiet {
        session::note_after(&store_summary(&rows));
    }
    if !all && rows.is_empty() && !app.cli.quiet {
        // `no results` alone reads as no database at all
        let others = store::all();
        if !others.is_empty() {
            let keys: Vec<String> = others.iter().map(|i| nexus::idb_key(i)).collect();
            let open = live.iter().filter(|i| keys.contains(&i.idb_key)).count();
            let here = if app.ws.dir.is_some() {
                "this workspace has no database"
            } else {
                "no workspace here (.rda.toml, in this directory or above)"
            };
            session::note_after(&format!(
                "{here}; rda's store has {} database{}{}: `rda ls --all` lists them",
                others.len(),
                if others.len() == 1 { "" } else { "s" },
                if open > 0 {
                    format!(", {open} open in IDA")
                } else {
                    String::new()
                }
            ));
        }
    }
    // a workspace's database is its alias: where IDA keeps it, with --all
    // or --fields idb
    let mut q = q.clone();
    if !all {
        q.fields.get_or_insert_with(|| "-idb".into());
    }
    list_local(app, rows, &q, false)
}

/// `ls --all`'s last line: the store's size, and what `rda prune` frees.
fn store_summary(rows: &[Json]) -> String {
    let n = |r: &Json, k: &str| r.get(k).and_then(Json::as_u64).unwrap_or(0);
    let dbs: Vec<&Json> = rows.iter().filter(|r| r.get("size").is_some()).collect();
    let total: u64 = dbs.iter().map(|r| n(r, "size") + n(r, "prev")).sum();
    let prev: u64 = dbs.iter().map(|r| n(r, "prev")).sum();
    let gone: Vec<&&Json> = dbs.iter().filter(|r| r.get("gone").is_some()).collect();
    let size = crate::render::size_text;
    let mut out = format!(
        "{} database{}, {}",
        dbs.len(),
        if dbs.len() == 1 { "" } else { "s" },
        size(total)
    );
    if prev > 0 {
        out += &format!(
            "; {} of it previous saves (`rda prune` deletes each once the save after it opens)",
            size(prev)
        );
    }
    if !gone.is_empty() {
        out += &format!(
            "; {} whose input is gone, {} (`rda prune --gone`)",
            gone.len(),
            size(gone.iter().map(|r| n(r, "size") + n(r, "prev")).sum())
        );
    }
    out
}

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
                session::shell_word(name)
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
            session::note(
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

pub fn status(app: &App, q: &QueryOpts) -> Result<String> {
    let root = store::root();
    let mut rows = Vec::new();
    crate::worker::prune();
    let now = crate::worker::now();
    for i in nexus::instances() {
        let idb = Path::new(&i.idb_path);
        let alias = app.ws.dbs.iter().find(|(_, e)| {
            store::locate_entry(e).is_ok_and(|d| nexus::idb_key(&d.idb) == i.idb_key)
        });
        let ours = crate::worker::read(i.pid);
        let in_store = idb.starts_with(&root);
        if alias.is_none() && !in_store && ours.is_none() {
            continue; // another tool's database
        }
        // an .i64 rda opened where it is: the path -d takes
        let name = match alias {
            Some((a, _)) => a.clone(),
            None if in_store => store::name_of(idb),
            None => session::shell_word(&idb.trim_prefix(&app.cwd).display().to_string()),
        };
        let mut r = serde_json::Map::new();
        r.insert("database".into(), json!(name));
        r.insert("pid".into(), json!(i.pid));
        r.insert("port".into(), json!(i.port));
        r.insert("backend".into(), json!(i.backend));
        if i.managed {
            r.insert("managed".into(), json!(true));
        }
        let jobs: Vec<String> = crate::background::of(idb)
            .into_iter()
            .map(|j| {
                let what = match j.cmd.as_str() {
                    "recover" => "recovery passes".to_string(),
                    c => c.replace('_', " "),
                };
                if j.progress.is_empty() {
                    format!("{what} (pid {})", j.pid)
                } else {
                    format!("{what}: {} (pid {})", j.progress, j.pid)
                }
            })
            .collect();
        if !jobs.is_empty() {
            r.insert("building".into(), json!(jobs.join("; ")));
        }
        if let Some(w) = ours {
            let state = w.state(now);
            r.insert("state".into(), json!(state.word()));
            if let Some(t) = w.since() {
                r.insert("since".into(), json!(crate::render::local_time(epoch(t))));
            }
            if let Some(c) = &w.call {
                r.insert("running".into(), json!(c.line()));
                if let Some(p) = c.client {
                    r.insert("client".into(), json!(p));
                }
                if let Some(d) = &c.doing {
                    r.insert("doing".into(), json!(d));
                }
            }
            if state == crate::worker::State::Stuck
                && let Some(t) = w.stalled(now)
            {
                r.insert("stalled".into(), json!(crate::worker::span(t)));
            }
        }
        r.insert("idb".into(), json!(i.idb_path));
        rows.push(Json::Object(r));
    }
    list_local(app, rows, q, false)
}

/// Seconds since the epoch as a time.
fn epoch(t: f64) -> std::time::SystemTime {
    std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs_f64(t.max(0.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_lock_is_exclusive_and_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let idb = dir.path().join("kc.km.AGXG15C.i64");
        let marker = idb.with_extension("i64.building");
        let lock = build_lock(&idb).unwrap();
        assert_eq!(std::fs::read(&marker).unwrap(), b"unfinished\n");
        assert!(build_lock(&idb).is_err(), "a second build waits its turn");
        drop(lock);
        assert!(!marker.exists(), "the lock's file goes with the build");
        drop(build_lock(&idb).unwrap());
    }
}
