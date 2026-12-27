//! Where databases live. A binary's database is rda's own:
//! `$XDG_DATA_HOME/rda/db/<name>-<sha256:8>/` holds a copy of the binary
//! and IDA's `<name>.i64` beside it, so rda never writes next to the input
//! (someone else's database may be there). A database is reused only for
//! the same contents. An `.i64` given directly is used in place.

mod aside;
mod files;
mod index;
mod known;
mod prepare;
pub mod unsaved;

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

use index::{load_index, remember_input, sha256_cached};

pub use aside::{
    ASIDE, aside, crashed_aside, drop_unpacked, held, keep_prev, move_aside, prev, prev_bytes,
    put_back, save_aside, set_aside,
};
pub use files::{
    KEPT, empty_folders, last_used, log_deleted, mark_used, own_bytes, remove_folder, remove_idb,
    save_stamp, size_of,
};
pub use index::{Input, input_of, last_export, remember_export, sha256_of, tidy_index};
pub use known::{all, copies, remember_workspace, store_names, unmade_image, workspaces};
pub use prepare::prepare;
pub use unsaved::Unsaved;

/// One database.
#[derive(Debug, Clone)]
pub struct Db {
    /// The input as the user named it (a binary or an `.i64`).
    pub input: PathBuf,
    /// The `.i64` (it may not exist yet).
    pub idb: PathBuf,
    /// What IDA opens when there is no `.i64` yet: the store's copy.
    pub source: PathBuf,
    /// The input's SHA-256, for a binary.
    pub sha256: Option<String>,
    /// A kernelcache's or a dyld shared cache's database.
    pub cache: Option<Cache>,
    /// A fat Mach-O's slice (`open --arch`): `source` is it, extracted.
    pub slice: Option<crate::fat::Slice>,
}

/// What kind of cache of images an input is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheKind {
    /// A kernelcache: the kernel and its kexts.
    Kernel,
    /// A dyld shared cache: an OS's libraries and frameworks.
    Dyld,
}

impl CacheKind {
    /// What it is called.
    #[must_use]
    pub fn what(self) -> &'static str {
        match self {
            CacheKind::Kernel => "kernelcache",
            CacheKind::Dyld => "dyld shared cache",
        }
    }

    /// `rda open`'s option naming an image of it.
    #[must_use]
    pub fn flag(self) -> &'static str {
        match self {
            CacheKind::Kernel => "--kext",
            CacheKind::Dyld => "--image",
        }
    }

    /// The kind of cache `path` is, and IDA's loader for it (its header
    /// only), or None.
    #[must_use]
    pub fn of(path: &Path) -> Option<(CacheKind, String)> {
        crate::kc::loader(path)
            .map(|l| (CacheKind::Kernel, l))
            .or_else(|| crate::dsc::loader(path).map(|l| (CacheKind::Dyld, l)))
    }
}

/// A database of a cache of images: its base (the kernel alone; a dyld
/// shared cache's header), or the base with images loaded.
#[derive(Debug, Clone)]
pub struct Cache {
    pub kind: CacheKind,
    /// IDA's loader for it (`--file-type`): the base, images on demand.
    pub loader: String,
    /// The images asked for (a kernelcache's kexts, whose libraries are
    /// loaded too; a dyld shared cache's install paths); none: the base.
    pub images: Vec<String>,
    /// The base database one with images starts as a copy of.
    pub base: PathBuf,
}

impl Db {
    /// A cache's database with images loaded beside its base.
    #[must_use]
    pub fn has_images(&self) -> bool {
        self.cache.as_ref().is_some_and(|c| !c.images.is_empty())
    }

    /// A cache's images whose database is still to be built: none there, or
    /// half of one (its build was killed: the build's lock file is there,
    /// and nobody holds it).
    #[must_use]
    pub fn unbuilt(&self) -> bool {
        let lock = self.idb.with_extension("i64.building");
        let killed = || {
            fs::File::open(&lock).is_ok_and(|f| {
                f.try_lock().is_ok() && lock.exists() // a build that just ended removed it, then let go
            })
        };
        self.has_images() && (!self.exists() || killed())
    }

    /// The input is no longer where it was: the store's copy stands in.
    #[must_use]
    pub fn gone(&self) -> bool {
        self.source != self.idb && !self.input.exists()
    }
}

impl Db {
    /// The database `idb` by its file alone: no input known, no images.
    #[must_use]
    pub fn of_idb(idb: PathBuf) -> Db {
        Db {
            input: idb.clone(),
            source: idb.clone(),
            idb,
            sha256: None,
            cache: None,
            slice: None,
        }
    }

    /// The store's database of the binary `input`, by its hash: in
    /// `<name>-<hash>/`, beside the store's copy.
    fn of_binary(input: PathBuf, sha256: String) -> Db {
        let name = input
            .file_name()
            .map_or_else(|| "input".into(), |s| s.to_string_lossy().into_owned());
        let dir = root().join(format!("{name}-{}", &sha256[..8]));
        Db {
            idb: dir.join(format!("{name}.i64")),
            source: dir.join(&name),
            input,
            sha256: Some(sha256),
            cache: None,
            slice: None,
        }
    }

    /// With what `file` (the input, or the store's copy of it) is a cache of.
    fn with_cache_of(mut self, file: &Path) -> Db {
        self.cache = CacheKind::of(file).map(|(kind, loader)| Cache {
            kind,
            loader,
            images: Vec::new(),
            base: self.idb.clone(),
        });
        self
    }

    #[must_use]
    pub fn exists(&self) -> bool {
        self.idb.is_file()
    }

    #[must_use]
    pub fn name(&self) -> String {
        name_of(&self.idb)
    }
}

/// What a database is called where no alias names it: its file's stem.
#[must_use]
pub fn name_of(idb: &Path) -> String {
    idb.file_stem()
        .map_or_default(|s| s.to_string_lossy().into_owned())
}

#[must_use]
pub fn root() -> PathBuf {
    crate::pkg::xdg("XDG_DATA_HOME", ".local/share").join("rda/db")
}

fn is_idb(p: &Path) -> bool {
    p.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("i64") || e.eq_ignore_ascii_case("idb"))
}

/// The database for `input`. A binary is hashed (cached by path, size and
/// modification time) to find its store directory; one no longer there
/// (moved, deleted) by the hash its path had, while the store holds its
/// copy (`Db::gone`).
pub fn locate(input: &Path) -> Result<Db> {
    let abs = match fs::canonicalize(input) {
        Ok(abs) => abs,
        Err(e) => {
            return stored(input).ok_or_else(|| Error::Usage(format!("{}: {e}", input.display())));
        }
    };
    if is_idb(&abs) {
        return Ok(Db::of_idb(abs));
    }
    if !abs.is_file() {
        return Err(Error::Usage(format!("{} is not a file", input.display())));
    }
    let sha = sha256_cached(&abs)?;
    let db = Db::of_binary(abs.clone(), sha).with_cache_of(&abs);
    if let Some(dir) = db.idb.parent() {
        remember_input(dir, &abs);
    }
    Ok(db)
}

/// Why a compressed `file` isn't opened: IDA would take its bytes for
/// code. A distribution's kernel modules are.
pub fn compressed(file: &Path) -> Option<String> {
    let mut head = [0; 6];
    fs::File::open(file).ok()?.read_exact(&mut head).ok()?;
    let (by, ends) = match head {
        [0x28, 0xB5, 0x2F, 0xFD, ..] => ("zstd", "zst"),
        [0xFD, b'7', b'z', b'X', b'Z', 0] => ("xz", "xz"),
        [0x1F, 0x8B, 8, ..] => ("gzip", "gz"),
        [b'B', b'Z', b'h', b'1'..=b'9', 0x31, 0x41] => ("bzip2", "bz2"),
        _ => return None,
    };
    let word = |p: &Path| crate::say::shell_word(&p.display().to_string());
    let here = std::env::current_dir().unwrap_or_default();
    let shown = file.strip_prefix(here).unwrap_or(file);
    let to = match (file.extension(), file.file_stem()) {
        (Some(e), Some(stem)) if e.eq_ignore_ascii_case(ends) => word(Path::new(stem)),
        _ => "FILE".to_string(),
    };
    Some(format!(
        "{} is compressed: `{by} -dc {} > {to}`, then open that (--processor and --base open it as it is, raw bytes)",
        shown.display(),
        word(shown)
    ))
}

/// The store has the copy of a binary that was at `input`.
#[must_use]
pub fn known(input: &Path) -> bool {
    stored(input).is_some()
}

/// The database of a binary no longer at `input`: the one the hash
/// recorded for the path names, when the store has its copy.
fn stored(input: &Path) -> Option<Db> {
    let abs = std::path::absolute(input).ok()?;
    let name = abs.file_name()?.to_string_lossy().into_owned();
    let real = abs
        .parent()
        .and_then(|d| fs::canonicalize(d).ok())
        .map(|d| d.join(&name));
    let index = load_index();
    let sha = [Some(&abs), real.as_ref()]
        .into_iter()
        .flatten()
        .find_map(|p| index.files.get(&p.display().to_string()))?
        .sha256
        .clone();
    sha.get(..8)?; // an index someone else wrote
    let db = Db::of_binary(abs, sha);
    let copy = db.source.clone();
    copy.is_file().then(|| db.with_cache_of(&copy))
}

/// The database a workspace entry names: a file's, or a cache's with
/// images (`<cache>.<image>.i64` beside the base).
pub fn locate_entry(e: &crate::workspace::Entry) -> Result<Db> {
    let mut db = locate(&e.path)?;
    if let Some(arch) = &e.arch {
        // a fat file's slice: `<name>.<arch>`, extracted beside the copy
        let from = if db.input.is_file() {
            &db.input
        } else {
            &db.source
        };
        let slices = crate::fat::read(from)?.ok_or_else(|| {
            Error::Usage(format!(
                "{} is not a fat Mach-O: --arch picks one of a fat file's slices",
                e.path.display()
            ))
        })?;
        let slice = crate::fat::find(&slices, arch, &e.path)?.clone();
        let name = db
            .source
            .file_name()
            .map_or_default(|s| s.to_string_lossy().into_owned());
        db.idb = db
            .source
            .with_file_name(format!("{name}.{}.i64", slice.arch));
        db.source = db.source.with_file_name(format!("{name}.{}", slice.arch));
        db.slice = Some(slice);
        return Ok(db);
    }
    if e.images.is_empty() {
        return Ok(db);
    }
    let Some(cache) = db.cache.as_mut() else {
        return Err(Error::Usage(format!(
            "{} is neither a kernelcache nor a dyld shared cache: --kext and --image need one",
            e.path.display()
        )));
    };
    cache.images.clone_from(&e.images);
    let label = crate::workspace::alias_for(e);
    let name = db
        .source
        .file_name()
        .map_or_default(|s| s.to_string_lossy().into_owned());
    db.idb = db.source.with_file_name(format!("{name}.{label}.i64"));
    if db.idb.is_file() {
        record_images(&db.idb, &e.images);
    }
    Ok(db)
}

/// The file beside a cache's image database naming the images it was
/// opened for, one a line (`<name>.i64.images`): named by its path rather
/// than its alias, the database still knows them (`find c`'s scope).
fn images_file(idb: &Path) -> PathBuf {
    let mut s = idb.as_os_str().to_owned();
    s.push(".images");
    PathBuf::from(s)
}

fn record_images(idb: &Path, images: &[String]) {
    let f = images_file(idb);
    let text = images.join("\n") + "\n";
    if fs::read_to_string(&f).ok().as_deref() != Some(text.as_str()) {
        let _ = fs::write(&f, text);
    }
}

/// The images `db` was opened for: its alias's, or those recorded beside
/// its database once an alias named it (`images_file`).
#[must_use]
pub fn opened_images(db: &Db) -> Vec<String> {
    if let Some(c) = &db.cache
        && !c.images.is_empty()
    {
        return c.images.clone();
    }
    fs::read_to_string(images_file(&db.idb))
        .map(|t| {
            t.lines()
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// A cache's base database (`<cache>.i64` beside the store's copy of the
/// cache: a kernelcache's kernel alone, a dyld shared cache's header), the
/// one its databases with images start as a copy of: its kind.
#[must_use]
pub fn base_of(idb: &Path) -> Option<CacheKind> {
    let source = idb.with_extension("");
    if idb
        .parent()
        .is_none_or(|d| d.parent() != Some(root().as_path()))
        || !source.is_file()
    {
        return None;
    }
    CacheKind::of(&source).map(|(k, _)| k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_database_named_by_its_path_knows_its_images() {
        let dir = tempfile::tempdir().unwrap();
        let idb = dir.path().join("kc.km.AGXG15C.i64");
        let by_path = Db::of_idb(idb.clone());
        assert!(opened_images(&by_path).is_empty());
        let images = vec![
            "com.apple.AGXG15C".to_string(),
            "com.apple.iokit.IOGPUFamily".into(),
        ];
        record_images(&idb, &images);
        assert_eq!(opened_images(&by_path), images);
        // the alias's own win
        let mut by_alias = by_path.clone();
        by_alias.cache = Some(Cache {
            kind: CacheKind::Kernel,
            loader: String::new(),
            images: vec!["com.apple.X".into()],
            base: idb.clone(),
        });
        assert_eq!(opened_images(&by_alias), ["com.apple.X"]);

        // built, unless its build was killed
        assert!(by_alias.unbuilt());
        fs::write(&idb, "x").unwrap();
        assert!(!by_alias.unbuilt());
        let lock = idb.with_extension("i64.building");
        fs::write(&lock, "unfinished\n").unwrap();
        assert!(by_alias.unbuilt());
        let held = fs::File::open(&lock).unwrap();
        held.lock().unwrap();
        assert!(!by_alias.unbuilt(), "it is being built");
    }
}
