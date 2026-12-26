//! The names a workspace has for its databases: the alias `rda open`
//! records, and the default that `rda use` sets.

use std::path::{Path, PathBuf};

use super::message;
use super::target::Target;
use crate::app::App;
use crate::cli::OpenArgs;
use crate::error::Result;
use crate::workspace::{self, Entry};
use crate::{say, store};

/// What a database is called after `open`.
pub(super) struct Called {
    /// What `-d` takes: its alias, else a path.
    pub name: String,
    /// The alias file that changed: a line to commit, or to take back.
    pub recorded: Option<PathBuf>,
    /// It is the workspace's default.
    pub default: bool,
}

/// Record the alias of what `open` opened, as `--name` and `--no-alias`
/// say: else the one the file or the images have, else one from their name.
///
/// It becomes the default only when there is none: a default someone chose
/// stays, so commands without `-d` never move to a database opened for a
/// look (or to another build with the same names, whose answers would look
/// right). An `.i64` opened where it is, unnamed, gets no alias: its path
/// names it, and a private copy for one task stays out of a shared
/// `.rda.toml`.
pub(super) fn record(app: &App, a: &OpenArgs, t: &Target) -> Result<Called> {
    let (entry, db) = (&t.entry, &t.db);
    let known = t.alias.as_deref().or_else(|| app.ws.alias_of(entry));
    let default = if app.ws.default.is_none() {
        workspace::Default::IfNone
    } else {
        workspace::Default::Keep
    };
    let (alias, recorded) = match (a.name.as_deref().or(known), a.no_alias) {
        (known, true) => (known.map(str::to_string), None),
        (Some(n), false) => (Some(n.to_string()), remember(app, n, entry, default)?),
        (None, false) if db.source != db.idb => {
            let (n, file) = remember_new(app, entry, default)?;
            (Some(n), file)
        }
        (None, false) => (None, None),
    };
    let default = match &recorded {
        Some(f) => workspace::Workspace::load(f.parent().map(Path::to_path_buf))
            .ok()
            .and_then(|w| w.default),
        None => app.ws.default.clone(),
    };
    let unnamed = alias.is_none();
    // a cache's images have no path of their own but their database's
    let name = alias.unwrap_or_else(|| {
        let p = if entry.images.is_empty() {
            entry.path.trim_prefix(&app.cwd)
        } else {
            &db.idb
        };
        p.display().to_string()
    });
    if let Some(d) = &default
        && *d != name
    {
        let word = say::shell_word(&name);
        let more = match (unnamed, a.no_alias) {
            (false, _) => format!(", `rda use {word}` makes it the default"),
            (true, true) => String::new(),
            (true, false) => " (--name NAME gives it an alias)".into(),
        };
        say::note(
            app.cli.quiet,
            &format!(
                "the default database stays {d}: -d {word} picks this one for a command{more}"
            ),
        );
    }
    Ok(Called {
        default: default.as_ref() == Some(&name),
        name,
        recorded,
    })
}

/// Record `alias = entry` in the workspace's alias file
/// (`Workspace::alias_file`), as its default too as `default` says: the
/// file, when it changed. A `.rda.local.toml` it makes beside a tracked
/// `.rda.toml` is named in a note, until git ignores it.
pub(super) fn remember(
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
