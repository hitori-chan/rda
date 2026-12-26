//! The command's context: parsed flags, settings, workspace, output format,
//! and which database a command means.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::Duration;

use crate::cli::{CfgCmd, Cli, Commands};
use crate::config::Config;
use crate::error::{Error, Result};
use crate::render::Format;
use crate::say::{self, shell_word};
use crate::session::{Opts, Session};
use crate::store::{self, Db};
use crate::workspace::{self, Workspace};

pub struct App {
    pub cli: Cli,
    pub config: Config,
    pub ws: Workspace,
    pub cwd: PathBuf,
    pub tty: bool,
    /// stdout is a pipe a list's rows go into page by page (`| head` ends
    /// the search); not in a batch, whose outputs follow their headers.
    pub paged: bool,
}

impl App {
    pub fn new(cli: Cli) -> Result<App> {
        let cwd =
            std::env::current_dir().map_err(|e| Error::Other(format!("current directory: {e}")))?;
        let dir = workspace::find(&cwd);
        let ws = Workspace::load(dir)?;
        // what `cfg unset` takes out may be what is wrong with it
        let unset = matches!(
            &cli.command,
            Commands::Cfg {
                action: Some(CfgCmd::Unset { .. })
            }
        );
        let config = Config::load(&ws.files)
            .or_else(|e| if unset { Ok(Config::default()) } else { Err(e) })?;
        Ok(App {
            cli,
            config,
            ws,
            cwd,
            tty: std::io::stdout().is_terminal(),
            paged: stdout_is_pipe(),
        })
    }

    /// The output format: `--json`, `-o`, else `text` for dis/dec (their
    /// text, on a terminal and piped), else the `format` setting, else table
    /// on a terminal and compact rows piped (an agent's shell: the fewest
    /// tokens that keep every field).
    pub fn format(&self, text: Option<Format>) -> Result<Format> {
        if self.cli.json {
            return Ok(Format::Json);
        }
        if let Some(f) = self.cli.format {
            return Ok(f);
        }
        if let Some(t) = text {
            return Ok(t);
        }
        let set = self.config.text("format");
        if set != "auto" && !set.is_empty() {
            return Format::parse(&set);
        }
        Ok(Format::auto(self.tty))
    }

    /// The rows a list over the database shows without --limit: the
    /// `limit` setting's (100) on a terminal, which says so when it cuts;
    /// every row elsewhere, unless someone set it. A program reads them
    /// there (grep, wc, a file), and a cut it can't see is a wrong answer.
    pub fn default_limit(&self) -> Result<Option<usize>> {
        if !self.tty && self.config.get("limit").1 == crate::config::Source::Default {
            return Ok(None);
        }
        let n = self.config.number("limit")?;
        Ok(if n == 0 {
            None
        } else {
            usize::try_from(n).ok()
        })
    }

    pub fn opts(&self) -> Result<Opts> {
        let call = self
            .cli
            .timeout
            .unwrap_or(self.config.number("timeout.call")?);
        Ok(Opts {
            timeout: call as f64,
            open_timeout: self.config.number("timeout.open")? as f64,
            idle: self.config.number("worker.idle")?,
            max: self.config.number("worker.max")?,
            spawn_wait: Duration::from_secs(self.config.number("timeout.launch")?),
            close_wait: None,
            nexus: PathBuf::from(self.config.text("nexus.cmd")),
            quiet: self.cli.quiet,
            verbose: self.cli.verbose,
            alias: None,
            load: Vec::new(),
        })
    }

    /// The options for `db`'s session: its alias names it in notes and
    /// errors that give a command.
    pub fn opts_for(&self, db: &Db) -> Result<Opts> {
        let mut o = self.opts()?;
        o.alias = self.alias_of(db);
        Ok(o)
    }

    /// The database `-d` names, else the workspace default.
    pub fn db(&self) -> Result<Db> {
        let name = match (&self.cli.db, &self.ws.default) {
            (Some(d), _) | (None, Some(d)) => d.clone(),
            (None, None) => {
                return Err(Error::Usage(
                    "no database: pass -d DB (an alias, a binary or an .i64), or `rda open FILE` to make one the workspace default"
                        .into(),
                ));
            }
        };
        self.resolve(&name)
    }

    /// The workspace default when a command takes it without `-d` and the
    /// workspace has other databases: empty answers and misses name it, so
    /// an answer from the wrong database shows.
    #[must_use]
    pub fn implicit_db(&self) -> Option<&str> {
        if self.cli.db.is_some() || self.ws.dbs.len() < 2 {
            return None;
        }
        self.ws.default.as_deref()
    }

    /// A target no address or name matched that is one of the workspace's
    /// databases (`rda dec KC_PMGR 0x…`, -d left out): the command with
    /// `-d` (`rda -d KC_PMGR dec 0x…`).
    #[must_use]
    pub fn database_tip(&self, word: &str) -> Option<String> {
        if self.cli.db.is_some() || self.ws.alias(word).is_none() {
            return None;
        }
        let mut line = vec![format!("-d {}", shell_word(word))];
        let mut dropped = false;
        for a in argv() {
            if !dropped && a == word {
                dropped = true;
                continue;
            }
            line.push(shell_word(&a));
        }
        Some(format!("{word} is a database here: rda {}", line.join(" ")))
    }

    /// An alias, or a path; else, with a note, the one database another
    /// workspace's alias or a name in rda's store gives (`resolve_here`'s
    /// miss from `/tmp`, an image's name).
    pub fn resolve(&self, name: &str) -> Result<Db> {
        if let Some(db) = self.resolve_here(name)? {
            return Ok(db);
        }
        if let Some(db) = self.resolve_elsewhere(name)? {
            return Ok(db);
        }
        Err(self.no_database(name))
    }

    /// An alias of this workspace, or a path: what `rm` and `use` take.
    pub fn resolve_exact(&self, name: &str) -> Result<Db> {
        self.resolve_here(name)?
            .ok_or_else(|| self.no_database(name))
    }

    fn resolve_here(&self, name: &str) -> Result<Option<Db>> {
        if let Some(e) = self.ws.alias(name) {
            let db = store::locate_entry(e)?;
            if db.gone() && db.exists() {
                say::note(
                    self.cli.quiet,
                    &format!(
                        "{name}'s input, {}, is gone: its database answers (the store has a copy of the file)",
                        e.path.display()
                    ),
                );
            }
            if let Some(dir) = &self.ws.dir {
                store::remember_workspace(dir);
            }
            return Ok(Some(db));
        }
        let p = self.cwd.join(name);
        if p.exists() {
            return store::locate(&p).map(Some);
        }
        Ok(None)
    }

    /// A name no alias here and no file is: a binary's database by the
    /// `.i64` it would have beside it (`x.macho.i64`), or the one database
    /// another workspace's alias (a workspace rda used) or rda's store
    /// (`store_names`) names. Several: an error that lists them.
    fn resolve_elsewhere(&self, name: &str) -> Result<Option<Db>> {
        if let Some(input) = name.strip_suffix(".i64").map(|i| self.cwd.join(i))
            && input.is_file()
            && let Ok(db) = store::locate(&input)
            && db.exists()
        {
            say::note(
                self.cli.quiet,
                &format!("{name} is no file: {}'s database answers", input.display()),
            );
            return Ok(Some(db));
        }
        let mut found: Vec<(Db, String)> = Vec::new();
        // an alias names its database whether built yet or not (the next
        // command builds it); a store name, one that is there
        let mut add = |db: Db, how: String| {
            if !found.iter().any(|(d, _)| d.idb == db.idb) {
                found.push((db, how));
            }
        };
        for dir in store::workspaces() {
            if self.ws.dir.as_ref() == Some(&dir) {
                continue;
            }
            let Ok(ws) = Workspace::load(Some(dir)) else {
                continue;
            };
            if let Some(e) = ws.alias(name)
                && let Ok(db) = store::locate_entry(e)
            {
                let files = ws.files.iter().map(|f| f.display().to_string());
                add(
                    db,
                    format!("the alias in {}", files.collect::<Vec<_>>().join(" and ")),
                );
            }
        }
        for idb in store::all() {
            if store::store_names(&idb).iter().any(|n| n == name)
                && let Ok(db) = store::locate(&idb)
                && db.exists()
            {
                add(db, format!("{}, in rda's store", idb.display()));
            }
        }
        match found.len() {
            0 => Ok(None),
            1 => {
                // one: the database meant; -v says which
                let (db, how) = found.remove(0);
                if self.cli.verbose > 0 {
                    say::note(self.cli.quiet, &format!("{name}: {how}"));
                }
                Ok(Some(db))
            }
            _ => Err(Error::Usage(format!(
                "{name} names no database here, and {} elsewhere: {}; -d PATH picks one",
                found.len(),
                found
                    .iter()
                    .map(|(db, how)| format!("{} ({how})", db.idb.display()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    fn no_database(&self, name: &str) -> Error {
        if let Some((input, flag, image)) = store::unmade_image(&self.cwd.join(name)) {
            return Error::Usage(format!(
                "no database {name:?}: {image}'s is not made yet: `rda open {} {flag} {}` makes it (and an alias)",
                shell_word(&input.display().to_string()),
                shell_word(&image)
            ));
        }
        let aliases: Vec<&str> = self.ws.dbs.iter().map(|(k, _)| k.as_str()).collect();
        let files = self
            .ws
            .files
            .iter()
            .map(|f| f.display().to_string())
            .collect::<Vec<_>>()
            .join(" or ");
        let here = if self.ws.files.is_empty() {
            format!("a .rda.toml (none in {} or above)", self.cwd.display())
        } else if aliases.is_empty() {
            format!("{files}, which names no database")
        } else if aliases.len() <= FEW {
            format!("{files} ({})", aliases.join(", "))
        } else {
            let near = near(name, &aliases);
            let near = if near.is_empty() {
                String::new()
            } else {
                format!(", the closest {}", near.join(", "))
            };
            format!(
                "{files} ({} aliases{near}; `rda ls` lists them)",
                aliases.len()
            )
        };
        let why = format!(
            "no alias: not in {here}, another workspace rda used, or a database's name in rda's store"
        );
        Error::Usage(format!("no database {name:?}: not a file, and {why}"))
    }

    pub fn session_for(&self, db: &Db) -> Result<Session> {
        if db.unbuilt() {
            // A cache's images: built from its base database.
            return crate::cmds::open::build_images(self, db, false, true).map(|mut s| {
                s.stays = true;
                s
            });
        }
        let mut s = Session::connect(db, self.opts_for(db)?)?;
        s.stays = true;
        if s.spawned && !db.idb.is_file() {
            // A new database: analysis and the recovery passes come first.
            crate::cmds::open::finish(self, &s, false, false, None)?;
        }
        store::mark_used(&db.idb);
        Ok(s)
    }

    /// The workspace's alias for `db`.
    #[must_use]
    pub fn alias_of(&self, db: &Db) -> Option<String> {
        let entry = workspace::Entry {
            path: db.input.clone(),
            images: db.cache.as_ref().map_or_default(|c| c.images.clone()),
            arch: db.slice.as_ref().map(|s| s.arch.clone()),
        };
        self.ws.alias_of(&entry).map(str::to_string)
    }
}

/// stdout is a pipe (`| head`, `| grep`), not a file or a terminal.
fn stdout_is_pipe() -> bool {
    // SAFETY: `stat` is plain data (all zeros a valid value); fstat only fills it.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(libc::STDOUT_FILENO, &raw mut st) == 0
            && st.st_mode & libc::S_IFMT == libc::S_IFIFO
    }
}

/// The words after `rda`, one that is no UTF-8 as it can be shown.
pub fn argv() -> impl Iterator<Item = String> {
    std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
}

/// As many aliases as an error lists whole.
const FEW: usize = 6;

/// The three of `names` most like `name`: those holding it (or in it)
/// first, then by the letters that differ, a third of them at most.
fn near<'a>(name: &str, names: &[&'a str]) -> Vec<&'a str> {
    let want = name.to_lowercase();
    let mut scored: Vec<(usize, &str)> = names
        .iter()
        .filter_map(|n| {
            let l = n.to_lowercase();
            let away = strsim::damerau_levenshtein(&want, &l);
            if l.contains(&want) || want.contains(&l) {
                return Some((0, *n));
            }
            (away <= want.chars().count().div_ceil(3)).then_some((away, *n))
        })
        .collect();
    scored.sort_by_key(|(away, _)| *away);
    scored.into_iter().map(|(_, n)| n).take(3).collect()
}
