//! What `rda open` opens: a file, one slice of it or some of a cache's
//! images, and the database that goes with it.

use std::path::{Path, PathBuf};

use super::images::images_in;
use crate::app::App;
use crate::cli::OpenArgs;
use crate::error::{Error, Result};
use crate::store::{self, CacheKind, Db};
use crate::workspace::Entry;
use crate::{fat, nexus, say};

/// What `open` opens.
pub(super) struct Target {
    pub entry: Entry,
    /// The alias that named it.
    pub alias: Option<String>,
    /// A fat Mach-O's slices.
    pub slices: Option<Vec<fat::Slice>>,
    pub db: Db,
}

impl Target {
    pub fn of(app: &App, a: &OpenArgs) -> Result<Target> {
        let (mut entry, mut alias) = named(app, a)?;
        let slices = if entry.images.is_empty() && entry.path.is_file() {
            fat::read(&entry.path)?
        } else {
            None
        };
        if let Some(arch) = &a.arch
            && let Some(picked) = slice(&entry.path, slices.as_deref(), arch)?
        {
            if entry.arch.as_ref() != Some(&picked) {
                alias = None; // it named the file, or another slice
            }
            entry.arch = Some(picked);
        }
        let db = store::locate_entry(&entry)?;
        Ok(Target {
            entry,
            alias,
            slices,
            db,
        })
    }

    /// Its path as a command run here takes it.
    pub fn word(&self, app: &App) -> String {
        say::shell_word(&self.entry.path.trim_prefix(&app.cwd).display().to_string())
    }

    /// Refuse `load`, how to read a raw image, for a database that is there
    /// already, or that IDA is making another way.
    pub fn takes(&self, app: &App, load: &[String]) -> Result<()> {
        if load.is_empty() {
            return Ok(());
        }
        let shown = self.entry.path.display();
        if self.db.exists() {
            return Err(Error::Usage(format!(
                "{shown} has a database already: --processor and --base say how to read the file for a new one (--fresh builds it again)"
            )));
        }
        // its first open goes on (one that ran out of time)
        if let Some(i) = nexus::find(&self.db.idb)?
            && !crate::worker::started_with(&i, load)
        {
            return Err(Error::Usage(format!(
                "IDA has {shown} open already, not as --processor and --base say: `rda -d {} close --no-save` first",
                self.word(app)
            )));
        }
        Ok(())
    }
}

/// FILE, a path or an alias of the workspace; without it `-d`'s database,
/// else the workspace's default. Its workspace entry (a cache's images as
/// the workspace keeps them), and the alias that named it.
fn named(app: &App, a: &OpenArgs) -> Result<(Entry, Option<String>)> {
    let (images, kind) = if a.image.is_empty() {
        (&a.kext, CacheKind::Kernel)
    } else {
        (&a.image, CacheKind::Dyld)
    };
    let word = match (&a.file, &app.cli.db, &app.ws.default) {
        (Some(f), _, _) => f.clone(),
        (None, Some(d), _) | (None, None, Some(d)) => PathBuf::from(d),
        (None, None, None) => {
            return Err(Error::Usage(
                "open takes FILE: a binary, an .i64, a kernelcache, a dyld shared cache, or an alias of .rda.toml"
                    .into(),
            ));
        }
    };
    let mut path = app.cwd.join(&word);
    if !path.is_file()
        && let Some(alias) = word.to_str()
        && let Some(e) = app.ws.alias(alias)
    {
        if images.is_empty() {
            return Ok((e.clone(), Some(alias.to_string())));
        }
        if !e.images.is_empty() {
            return Err(Error::Usage(format!(
                "{alias} is a cache's images already ({}): {} names others, with the cache's path",
                e.images.join(", "),
                kind.flag()
            )));
        }
        path.clone_from(&e.path);
    }
    let mut entry = Entry::file(path);
    if !images.is_empty() {
        entry.images = images_in(&entry.path, images, kind)?;
    }
    Ok((entry, None))
}

/// The slice of the file at `path` that `--arch` picks, by its own name;
/// None for a file that is no fat one but of that architecture.
fn slice(path: &Path, slices: Option<&[fat::Slice]>, arch: &str) -> Result<Option<String>> {
    if let Some(s) = slices {
        return Ok(Some(fat::find(s, arch, path)?.arch.clone()));
    }
    let thin = fat::thin_arch(path);
    if thin.as_ref().is_some_and(|t| t.eq_ignore_ascii_case(arch)) {
        return Ok(None);
    }
    Err(Error::Usage(format!(
        "{} is not a fat Mach-O{}: --arch picks one of a fat file's slices",
        path.display(),
        thin.map_or_else(String::new, |t| format!(" (it is {t} alone)"))
    )))
}

/// IDA's switches for a raw image: `-p` its processor, `-b` its address in
/// 16-byte paragraphs.
pub(super) fn raw_switches(a: &OpenArgs) -> Vec<String> {
    a.processor
        .iter()
        .map(|p| format!("-p{p}"))
        .chain(a.base.map(|b| format!("-b{:X}", b / 16)))
        .collect()
}
