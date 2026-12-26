//! Command handlers: each builds the package call, runs it, renders the
//! reply. `run` returns what goes to stdout.

pub mod diff;
mod exported;
pub mod gui;
pub mod help;
mod images;
mod matches;
pub mod open;
pub mod prune;
pub mod read;
pub mod tools;
pub mod write;

use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::{Map, Value as Json};

use crate::app::App;
use crate::cli::{Commands, FnCmd, QueryOpts, SymCmd};
use crate::error::{Error, Result};
use crate::plan::{self, Plan};
use crate::render::{self, Format};
use crate::session::{self, Session, SoFar};

/// The IDA processes a run talks to, by database: a batch reuses them.
#[derive(Default)]
pub struct Sessions {
    open: HashMap<PathBuf, Session>,
}

impl Sessions {
    /// The session for the database `app` names (`-d`, else the default).
    pub fn get(&mut self, app: &App) -> Result<&Session> {
        self.get_db(app, &app.db()?)
    }

    /// The session for `db` (another database than `-d`'s: `diff`).
    /// One open already takes this command's `-q`, `-v` and `--timeout`:
    /// each of a batch's lines has its own.
    pub fn get_db(&mut self, app: &App, db: &crate::store::Db) -> Result<&Session> {
        if let Some(s) = self.open.get_mut(&db.idb) {
            s.opts = app.opts_for(db)?;
        } else {
            let s = app.session_for(db)?;
            self.open.insert(db.idb.clone(), s);
        }
        Ok(&self.open[&db.idb])
    }

    pub fn take(&mut self, app: &App) -> Result<Session> {
        let db = app.db()?;
        match self.open.remove(&db.idb) {
            Some(mut s) => {
                s.opts = app.opts_for(&db)?;
                Ok(s)
            }
            None => app.session_for(&db),
        }
    }
}

/// Arguments that parse but can't apply, refused before any IDA work.
fn inapplicable(c: &Commands) -> Result<()> {
    use crate::cli::{MemCmd, TypeCmd};
    // list options on output that isn't rows
    let rows_only = |q: &QueryOpts, what: &str| {
        let given = q.given();
        if given.is_empty() {
            Ok(())
        } else {
            Err(usage(format!("{}: {what}", given.join(", "))))
        }
    };
    match c {
        Commands::Dec(a) if a.context.is_some() && a.grep.is_none() && a.at.is_none() => {
            Err(usage(
                "-C N: lines around --grep's matches or --at's line (--lines A:B is the window itself)",
            ))
        }
        Commands::Mem(MemCmd::Read {
            size: Some(_),
            num: Some(_),
            ..
        }) => Err(usage("SIZE (bytes) or -n N (values), not both")),
        Commands::Mem(MemCmd::Read {
            as_type: None, q, ..
        }) => rows_only(q, "for the rows of mem read --as; a hexdump is one block"),
        Commands::Type(TypeCmd::Field {
            name, r#type, rm, ..
        }) if !rm && (name.is_none() || r#type.is_none()) => Err(usage(
            "type field STRUCT OFFSET NAME TYPE sets the member there; --rm removes it",
        )),
        _ => Ok(()),
    }
}

pub fn run(app: &App, sessions: &mut Sessions) -> Result<String> {
    inapplicable(&app.cli.command)?;
    match &app.cli.command {
        Commands::Open {
            file,
            kext,
            image,
            arch,
            processor,
            base,
            btf,
            name,
            no_alias,
            no_recover,
            recover,
            fresh,
        } => open::open(
            app,
            file.as_deref(),
            kext,
            image,
            arch.as_deref(),
            &open::raw_switches(processor.as_deref(), *base),
            btf.as_deref(),
            match (name, no_alias) {
                (Some(n), _) => open::Alias::Named(n),
                (None, true) => open::Alias::Unrecorded,
                (None, false) => open::Alias::Auto,
            },
            *no_recover,
            *recover,
            *fresh,
        ),
        Commands::Info { strings, fields } => {
            let s = sessions.get(app)?;
            let r = s.call("info", serde_json::json!({"strings": strings}), None)?;
            object_fields(app, &r.value["data"], fields.as_deref())
        }
        Commands::Ls { all, check, q } => open::ls(app, *all, *check, q),
        Commands::Rm { db, force } => open::rm(app, db, *force),
        Commands::Prune {
            gone,
            unused,
            force,
            dry_run,
            yes,
        } => {
            let what = prune::What {
                gone: *gone,
                unused: *unused,
                force: *force,
            };
            prune::prune(app, what, *dry_run, *yes)
        }
        Commands::Use { db } => open::use_db(app, db.as_deref()),
        Commands::Save => {
            let s = sessions.get(app)?;
            s.save()?;
            Ok(message(app, &format!("saved {}", s.db.idb.display())))
        }
        Commands::Close { no_save, force } => {
            let db = app.db()?;
            if crate::nexus::find(&db.idb)?.is_none() {
                return Ok(message(app, &format!("{} is not open", db.idb.display())));
            }
            crate::background::stop(&db.idb, None); // its lease would keep the process up
            if *force {
                let msg = crate::session::close_force(&db, &app.opts_for(&db)?, !no_save)?;
                return Ok(message(app, &msg));
            }
            let idb = db.idb.clone();
            let mut opts = app.opts_for(&db)?;
            // a save takes what it takes; --timeout ends the wait, not the save
            opts.close_wait = app
                .cli
                .timeout
                .filter(|t| *t > 0)
                .map(std::time::Duration::from_secs);
            let s = match sessions.open.remove(&idb) {
                Some(s) => Ok(s),
                None => Session::attach(&db, opts.clone()),
            };
            match s {
                Ok(mut s) => {
                    s.opts.close_wait = opts.close_wait;
                    s.shutdown(!no_save)?;
                }
                // it was on its way out, and has gone
                Err(_) if crate::nexus::find(&idb)?.is_none() => {
                    return Ok(message(
                        app,
                        &format!(
                            "closed {}: IDA was saving and closing it already",
                            idb.display()
                        ),
                    ));
                }
                Err(e) => return Err(e),
            }
            Ok(message(
                app,
                &format!(
                    "closed {}{}",
                    idb.display(),
                    if *no_save { " without saving" } else { "" }
                ),
            ))
        }
        Commands::Status { q } => open::status(app, q),
        Commands::Dis(a) => read::dis(app, sessions.get(app)?, a),
        Commands::Dec(a) => read::dec(app, sessions.get(app)?, a),
        Commands::Fn(c @ (FnCmd::Create { .. } | FnCmd::Rm { .. })) => {
            write::func(app, sessions.get(app)?, c)
        }
        Commands::Fn(c) => read::func(app, sessions.get(app)?, c),
        Commands::Lvar(c) => write::lvar(app, sessions.get(app)?, c),
        Commands::Type(c) => write::types(app, sessions.get(app)?, c),
        Commands::Cmt(c) => write::cmt(app, sessions.get(app)?, c),
        Commands::Undo { list, redo, num } => {
            write::undo(app, sessions.get(app)?, *list, *redo, *num)
        }
        Commands::Tag(c) => write::tag(app, sessions.get(app)?, c),
        Commands::Patch(c) => write::patch(app, sessions.get(app)?, c),
        Commands::Export {
            out,
            fresh,
            force,
            for_db,
        } => write::export(
            app,
            sessions,
            out.as_deref(),
            *fresh,
            *force,
            for_db.as_deref(),
        ),
        Commands::Xref(c) => read::xref(app, sessions, c),
        Commands::Cg(c) => read::cg(app, sessions.get(app)?, c),
        Commands::Class(c) => read::class(app, sessions.get(app)?, c),
        Commands::Addr { targets, q } => read::addr(app, sessions.get(app)?, targets, q),
        Commands::Mem(c) => read::mem(app, sessions.get(app)?, c),
        Commands::Sym(SymCmd::Copy { other }) => write::sym_copy(app, sessions, other),
        Commands::Sym(c @ (SymCmd::Rename { .. } | SymCmd::Rm { .. })) => {
            write::sym(app, sessions.get(app)?, c)
        }
        Commands::Sym(c) => read::sym(app, sessions.get(app)?, c),
        Commands::Str(c) => read::strings(app, sessions.get(app)?, c),
        Commands::Find(c) => read::find(app, sessions.get(app)?, c),
        Commands::Diff(c) => diff::run(app, sessions, c),
        Commands::Py(a) => tools::py(app, sessions.get(app)?, a),
        Commands::Batch { file, keep_going } => {
            tools::batch(app, sessions, file.as_deref(), *keep_going)
        }
        Commands::Cfg { action } => tools::cfg(app, action.as_ref()),
        Commands::Doctor => tools::doctor(app),
        Commands::Gui(crate::cli::GuiCmd::Install) => gui::install(app),
        Commands::Gui(crate::cli::GuiCmd::Uninstall) => gui::uninstall(app),
        Commands::Help { topic } => help::help(topic),
    }
}

/// A list command: plan the query (`-f`, `--fields`, `--sort`, `--limit`,
/// `--count`), call, post-process, render. `field`: the row
/// field the package's `filter` matches (PATTERN). `capped`: a list over
/// the database, which the default row limit applies to.
#[allow(clippy::too_many_arguments)]
pub fn list(
    app: &App,
    s: &Session,
    cmd: &str,
    args: Map<String, Json>,
    q: &QueryOpts,
    pattern: Option<&str>,
    field: Option<&str>,
    capped: bool,
    text: Option<Format>,
) -> Result<String> {
    let fmt = app.format(text)?;
    let qa = q.to_plan(pattern);
    let cap = if capped { app.default_limit()? } else { None };
    let mut l = List {
        app,
        s,
        cmd,
        args,
        q,
        pattern,
        field,
        fmt,
    };
    if capped
        && cap.is_none()
        && app.paged
        && qa.limit.is_none()
        && !qa.count
        && qa.sort.is_none()
        && matches!(fmt, Format::Compact | Format::Jsonl)
    {
        return l.pages(&qa);
    }
    s.so_far
        .set(if qa.count { SoFar::No } else { SoFar::Asked });
    let (rows, _, cut) = l.page(&qa, cap, true)?;
    match cut {
        None => Ok(rows),
        Some(why) => Err(Error::Cut {
            rows,
            why: Box::new(why),
        }),
    }
}

/// Write to stdout now; false when its reader has gone.
fn put(out: &str) -> Result<bool> {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(Error::Other(format!("write stdout: {e}"))),
    }
}

/// The pipe's reader has gone (`| head` has its lines): a pipe with no
/// reader polls as an error; `ms` the time it has to go.
fn reader_gone(ms: i32) -> bool {
    let mut p = libc::pollfd {
        fd: libc::STDOUT_FILENO,
        events: 0,
        revents: 0,
    };
    // SAFETY: one pollfd of ours, for the call's length.
    unsafe { libc::poll(&raw mut p, 1, ms) > 0 && p.revents & (libc::POLLERR | libc::POLLHUP) != 0 }
}

/// A list command's call, for one page or all of it.
struct List<'a> {
    app: &'a App,
    s: &'a Session,
    cmd: &'a str,
    args: Map<String, Json>,
    q: &'a QueryOpts,
    pattern: Option<&'a str>,
    field: Option<&'a str>,
    fmt: Format,
}

/// The pages of rows into a pipe: 100, 1,000, then the rest.
const PAGES: [usize; 2] = [100, 1000];

impl List<'_> {
    /// Every row into a pipe, a page at a time while its reader is there:
    /// `| head` has its lines from the first, and the search stops. A page
    /// reads the rows before it again, so the third is all the rest. Out of
    /// time at one, it has all the rows there are, and is the last.
    fn pages(&mut self, qa: &crate::plan::QueryArgs) -> Result<String> {
        self.s.so_far.set(SoFar::All);
        let start = qa.offset.unwrap_or(0);
        let mut done = 0;
        for (i, size) in PAGES.iter().map(|&n| Some(n)).chain([None]).enumerate() {
            let mut p = qa.clone();
            p.offset = Some(start + done).filter(|&o| o > 0);
            p.limit = Some(size.unwrap_or(0));
            let (out, n, cut) = self.page(&p, None, i == 0)?;
            let there = put(&out)?;
            if let Some(e) = cut {
                return Err(e);
            }
            if !there {
                break;
            }
            done += n;
            if size.is_none_or(|s| n < s) || reader_gone(if i == 0 { 100 } else { 10 }) {
                break;
            }
        }
        Ok(String::new())
    }

    /// One call: the rows rendered, how many of them the options kept, and
    /// why they aren't all there (`Reply::cut`).
    /// `first`: what an empty answer says (a next page may be empty).
    fn page(
        &self,
        qa: &crate::plan::QueryArgs,
        cap: Option<usize>,
        first: bool,
    ) -> Result<(String, usize, Option<Error>)> {
        let (app, s, q, field, fmt) = (self.app, self.s, self.q, self.field, self.fmt);
        let plan = Plan::build(qa, cap, field)?;
        let r = s.call(
            self.cmd,
            plan::fetch_to_value(&plan.fetch, self.args.clone()),
            None,
        )?;
        let plan = if r.cut.is_some() && s.so_far.get() == SoFar::All {
            let all = crate::plan::QueryArgs {
                limit: Some(0),
                ..qa.clone()
            };
            Plan::build(&all, cap, field)?
        } else {
            plan
        };
        let v = r.value;
        if v.get("count_only").and_then(Json::as_bool) == Some(true) {
            let total = v.get("total").and_then(Json::as_u64).unwrap_or(0);
            let out = match &plan.post {
                Some(p) => p.count_from_total(total),
                None => format!("{total}\n"),
            };
            return Ok((out, 0, None));
        }
        let rows = match v.get("rows") {
            Some(Json::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        let total = v.get("total").and_then(Json::as_u64);
        let truncated = v.get("truncated").and_then(Json::as_bool) == Some(true);
        let shown = rows.len();
        // the rows on this page: an offset applied here skips some of them
        let page = plan.post.as_ref().map_or(shown, |p| {
            let limit = p.limit.filter(|&l| l > 0).unwrap_or(usize::MAX);
            shown.saturating_sub(p.offset.unwrap_or(0)).min(limit)
        });
        let (mut out, kept) = match plan.post {
            Some(p) if p.count_only => (p.process(rows, fmt, app.cli.quiet)?, page),
            Some(p) => {
                let asked = p.asked();
                let rows = p.kept(rows, app.cli.quiet || !first, truncated || !first)?;
                (render::render_fields(&rows, &asked, fmt)?, rows.len())
            }
            None => (render::render(&rows, fmt)?, shown),
        };
        if (!first || r.cut.is_some()) && kept == 0 {
            out.clear(); // the rows ended on the page before, or some may come: "no results" isn't so
        }
        if r.cut.is_some() && shown == 0 {
            return Ok((out, 0, r.cut));
        }
        if first
            && shown == 0
            && !qa.count
            && self.cmd != "xref_in" // the rows are OTHER's: its note says why there are none
            && let Some(d) = app.implicit_db()
        {
            session::note(
                app.cli.quiet,
                &format!("no rows in {d}, the workspace default (-d picks another database)"),
            );
        }
        if first
            && shown == 0
            && let Some(p) = self.pattern.filter(|p| crate::plan::is_regex(p))
        {
            let f = field.unwrap_or("name");
            session::note(
                app.cli.quiet,
                &format!(
                    "no {f} matches the regular expression {p:?} (any case); the text itself: -f \"{f} ~ '{p}'\""
                ),
            );
        }
        if first
            && shown == 0
            && self.cmd == "str_ls"
            && q.filter.is_empty()
            && let Some(p) = self.pattern.filter(|p| !crate::plan::is_regex(p))
        {
            let p = session::shell_word(p);
            session::note(
                app.cli.quiet,
                &format!("no defined string contains it: `rda find str {p}` searches memory too"),
            );
        }
        if first
            && shown == 0
            && let Some(Ok(f)) = q.filter().as_deref().map(rda_common::filter::Filter::parse)
        {
            for (f, p) in f.texts().into_iter().filter(|(_, p)| regex_like(p)) {
                session::note(
                    app.cli.quiet,
                    &format!(
                        "no {f} contains {p:?}: `~` is text; a regular expression is -f \"{f} =~ '{p}'\""
                    ),
                );
            }
        }
        if truncated && plan.hint_truncated && !qa.count {
            let total = total.map_or_else(String::new, |t| format!(" of {t}"));
            // -q drops notes, never the word that the answer was cut
            session::note_after(&format!("{page}{total} rows: --limit 0 for all"));
        }
        Ok((out, kept, r.cut))
    }
}

/// A pattern written as a regular expression (`a|b`, `^init`): `ls`
/// takes text. C++ names hold `(`, `*`, `<`, so those don't count.
fn regex_like(p: &str) -> bool {
    p.contains(['|', '^', '$', '[', '\\', '?', '+']) || p.contains(".*")
}

/// Rows rda built itself (no IDA call), through the same list options;
/// `capped`: a list over the whole database (`diff prog`) stops at the
/// default limit, a list of what was asked for (`addr`, `fn mem`)
/// doesn't.
pub fn list_local(app: &App, mut rows: Vec<Json>, q: &QueryOpts, capped: bool) -> Result<String> {
    for r in &mut rows {
        if let Json::Object(m) = r {
            m.retain(|_, v| !v.is_null());
        }
    }
    let cap = if capped { app.default_limit()? } else { None };
    let fmt = app.format(None)?;
    let qa = q.to_plan(None);
    Plan::local(&qa, cap)?.process(rows, fmt, app.cli.quiet)
}

/// One object with `--fields` applied.
pub fn object_fields(app: &App, v: &Json, fields: Option<&str>) -> Result<String> {
    match fields {
        Some(f) => {
            let v = plan::project_object(v.clone(), f)?;
            match app.format(None)? {
                fmt @ (Format::Csv | Format::Tsv) => {
                    let columns = plan::Columns::parse(f)?;
                    render::render_fields(&[v], columns.asked(), fmt)
                }
                _ => object(app, &v),
            }
        }
        None => object(app, v),
    }
}

/// One object: `key  value` lines on a terminal, else JSON.
pub fn object(app: &App, v: &Json) -> Result<String> {
    let fmt = app.format(None)?;
    Ok(match (fmt, v) {
        (Format::Table | Format::Compact, Json::Object(m)) => render::render_object(m),
        (Format::Json, _) => serde_json::to_string_pretty(v).unwrap_or_default() + "\n",
        _ => render::render(std::slice::from_ref(v), fmt)?,
    })
}

/// A short confirmation: text in a format for people (a terminal's, a
/// pipe's compact), else `{"ok":true,"msg":…}`.
#[must_use]
pub fn message(app: &App, msg: &str) -> String {
    if app.format(None).is_ok_and(Format::is_human) {
        crate::session::message(msg) + "\n"
    } else {
        format!("{}\n", serde_json::json!({"ok": true, "msg": msg}))
    }
}

/// A request's arguments: the pairs whose value isn't null.
pub fn args<'a>(pairs: impl IntoIterator<Item = (&'a str, Json)>) -> Map<String, Json> {
    pairs
        .into_iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

pub fn usage(msg: impl Into<String>) -> Error {
    Error::Usage(msg.into())
}

/// The text a command reads: as given, from a file, or with neither from
/// stdin; `-` stands for stdin in either place. `what` says what the
/// command takes, for a terminal with nothing piped in.
pub fn input_text(
    given: Option<&str>,
    file: Option<&std::path::Path>,
    what: &str,
) -> Result<String> {
    use std::io::{IsTerminal, Read};
    match (given, file) {
        (Some(t), _) if t != "-" => return Ok(t.to_string()),
        (None, Some(f)) if f.as_os_str() != "-" => {
            return std::fs::read_to_string(f).map_err(|e| usage(format!("{}: {e}", f.display())));
        }
        _ => {}
    }
    let mut stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(usage(format!(
            "{what}; stdin is a terminal, with nothing piped in"
        )));
    }
    let mut t = String::new();
    stdin
        .read_to_string(&mut t)
        .map_err(|e| usage(format!("stdin: {e}")))?;
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::{inapplicable, regex_like};

    #[test]
    fn options_that_cant_apply_are_refused() {
        let check = |line: &str| {
            inapplicable(
                &crate::cli::try_parse_from(crate::cli::argv(line))
                    .unwrap()
                    .command,
            )
        };
        for refused in [
            "mem read main 32 --as u32 -n 2",
            "mem read main -f x",
            "type field S 0x10",
        ] {
            assert!(check(refused).is_err(), "{refused}");
        }
        for fine in [
            "fn mem main --limit 2",
            "mem read main --as u32 -n 8 --count",
            "mem read main 32 --as u32",
            "type field S 0x10 --rm",
        ] {
            assert!(check(fine).is_ok(), "{fine}");
        }
    }

    #[test]
    fn patterns_that_read_as_regexes() {
        for p in ["main|init", "^init", "start$", "f[0-9]", "a.*b", "x+"] {
            assert!(regex_like(p), "{p}");
        }
        for p in ["OSObject::release(int)", "operator*", "Ring<Entry>", "init"] {
            assert!(!regex_like(p), "{p}");
        }
        // ls PATTERN: a regular expression when it is one, and compiles
        for p in [
            "main|init",
            "^init",
            "start$",
            "(?i)ave",
            "f[0-9]+",
            "a.*b",
            "Ring<.+>",
        ] {
            assert!(crate::plan::is_regex(p), "{p}");
        }
        for p in [
            "-[BKCatacomb writeData:]",
            "+[NSObject new]",
            "operator||",
            "_objc_msgSend$save:",
            "OSObject::release(int)",
            "AGX*Queue",
            "*foo|bar",
            "init",
        ] {
            assert!(!crate::plan::is_regex(p), "{p}");
        }
    }
}
