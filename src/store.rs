//! Where databases live. A binary's database is rda's own:
//! `$XDG_DATA_HOME/rda/db/<name>-<sha256:8>/` holds a copy of the binary
//! and IDA's `<name>.i64` beside it, so rda never writes next to the input
//! (someone else's database may be there). A database is reused only for
//! the same contents. An `.i64` given directly is used in place.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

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
    let word = |p: &Path| crate::session::shell_word(&p.display().to_string());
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

/// Put the copy of the binary in the store (first open). A dyld shared
/// cache's subcaches, which IDA reads from beside it, are links to the
/// input's (gigabytes), but for one ([`crate::dsc::stand_in`]): the input
/// must stay where it is while images are loaded.
pub fn prepare(db: &Db) -> Result<()> {
    if db.cache.as_ref().is_some_and(|c| c.kind == CacheKind::Dyld) {
        link_subcaches(db)?;
    }
    if let Some(slice) = &db.slice {
        return prepare_slice(db, slice);
    }
    if db.source == db.idb || db.source.is_file() {
        return Ok(());
    }
    copy_in(&db.input, &db.source)
}

/// Makes `to`, a file of the store, whole or not at all: `write` fills one
/// beside it, which doesn't stay when that fails (a full disk).
fn make(to: &Path, write: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let dir = to.parent().unwrap_or(Path::new("/"));
    let io = |p: &Path, e: std::io::Error| Error::Other(format!("{}: {e}", p.display()));
    fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
    let tmp = dir.join(format!(".new-{}", std::process::id()));
    write(&tmp)
        .and_then(|()| fs::rename(&tmp, to).map_err(|e| io(to, e)))
        .inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
}

/// The input's copy in the store.
fn copy_in(input: &Path, to: &Path) -> Result<()> {
    make(to, |tmp| {
        fs::copy(input, tmp)
            .map(drop)
            .map_err(|e| Error::Other(format!("copy {} into the store: {e}", input.display())))
    })
}

/// A fat file's slice in the store: the fat file's copy (as any input's,
/// which finds the database once the input is gone), and the slice
/// extracted from it beside, which IDA opens (`source`).
fn prepare_slice(db: &Db, slice: &crate::fat::Slice) -> Result<()> {
    if db.source.is_file() {
        return Ok(());
    }
    let name = db
        .input
        .file_name()
        .map_or_default(|s| s.to_string_lossy().into_owned());
    let fat = db.source.with_file_name(&name);
    if !fat.is_file() {
        copy_in(&db.input, &fat)?;
    }
    make(&db.source, |tmp| crate::fat::extract(&fat, slice, tmp))
}

/// Links in the store to a dyld shared cache's subcaches, beside the copy
/// of its top-level file.
fn link_subcaches(db: &Db) -> Result<()> {
    let dir = db.source.parent().unwrap_or(Path::new("/"));
    fs::create_dir_all(dir).map_err(|e| Error::Other(format!("{}: {e}", dir.display())))?;
    if db.gone() {
        return Err(Error::Usage(format!(
            "{} is gone: IDA loads images from the dyld shared cache's subcaches beside it (put it back, or open its databases by their .i64)",
            db.input.display()
        )));
    }
    let subs = crate::dsc::subcaches(&db.input);
    if subs.is_empty() {
        return Err(Error::Usage(format!(
            "{} has no subcaches beside it ({}.01, …): IDA reads the images from them",
            db.input.display(),
            db.input.display()
        )));
    }
    let link = |sub: &Path, link: &Path| {
        if link == sub || fs::read_link(link).is_ok_and(|t| t == sub) {
            return Ok(()); // the store's copy of the cache opened by its path: the links are its own
        }
        let _ = fs::remove_file(link);
        std::os::unix::fs::symlink(sub, link)
            .map_err(|e| Error::Other(format!("{}: {e}", link.display())))
    };
    let stand_in = crate::dsc::stand_in(&db.input, &subs);
    for sub in subs {
        let Some(name) = sub.file_name() else {
            continue;
        };
        let here = dir.join(name);
        match &stand_in {
            Some((file, bytes)) if *file == sub => {
                let mut whole = name.to_os_string();
                whole.push(crate::dsc::WHOLE);
                link(&sub, &dir.join(whole))?;
                if fs::symlink_metadata(&here).is_ok_and(|m| m.is_file())
                    && fs::read(&here).is_ok_and(|b| b == *bytes)
                {
                    continue;
                }
                make(&here, |tmp| {
                    fs::write(tmp, bytes)
                        .map_err(|e| Error::Other(format!("{}: {e}", here.display())))
                })?;
            }
            _ => link(&sub, &here)?,
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Default)]
struct Index {
    /// The hashes of the files rda hashed, by path (a cache: a file that
    /// changes gets its new hash).
    files: BTreeMap<String, Entry>,
    /// The paths each store folder's input was opened from: what `ls`
    /// and `prune --gone` look for.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    inputs: BTreeMap<String, Vec<String>>,
    /// The file each database's last `rda export --out` wrote, by `.i64`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    exports: BTreeMap<String, String>,
}

fn load_index() -> Index {
    fs::read(root().join("index.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_index(index: &Index) {
    let path = root().join("index.json");
    if fs::create_dir_all(root()).is_ok()
        && let Ok(text) = serde_json::to_vec(index)
    {
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        if fs::write(&tmp, text).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }
}

/// Change the index as it is now: one writer at a time, so what another
/// command recorded meanwhile stays. `change` says whether it did.
fn update_index(change: impl FnOnce(&mut Index) -> bool) {
    let _one = crate::pkg::lock(&root().join("index.json"));
    let mut index = load_index();
    if change(&mut index) {
        save_index(&index);
    }
}

/// `rda export` wrote `file` for the database `idb`: a save IDA can no
/// longer open, or a database built again, names it to replay.
pub fn remember_export(idb: &Path, file: &Path) {
    update_index(|index| {
        index
            .exports
            .insert(idb.display().to_string(), file.display().to_string());
        true
    });
}

/// The file `rda export --out` last wrote for `idb`, while it is there.
#[must_use]
pub fn last_export(idb: &Path) -> Option<PathBuf> {
    load_index()
        .exports
        .get(&idb.display().to_string())
        .map(PathBuf::from)
        .filter(|p| p.is_file())
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Entry {
    size: u64,
    mtime_ns: u128,
    /// The inode, and its last change (ns): another file put there with
    /// the same size and time (`cp -p`) is another file.
    inode: u64,
    ctime_ns: i128,
    sha256: String,
}

impl Entry {
    fn of(meta: &fs::Metadata, sha256: String) -> Entry {
        use std::os::unix::fs::MetadataExt;
        Entry {
            size: meta.len(),
            mtime_ns: mtime_ns(meta),
            inode: meta.ino(),
            ctime_ns: i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
            sha256,
        }
    }
}

/// A file's SHA-256, hashed once while the file stays as it is.
fn sha256_cached(path: &Path) -> Result<String> {
    let meta = fs::metadata(path).map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    let key = path.display().to_string();
    if let Some(e) = load_index().files.get(&key)
        && *e == Entry::of(&meta, e.sha256.clone())
    {
        return Ok(e.sha256.clone());
    }
    let sha = sha256_of(path)?; // seconds for a big one: the index is not held
    let entry = Entry::of(&meta, sha.clone());
    update_index(|index| {
        index.files.insert(key, entry);
        true
    });
    Ok(sha)
}

/// A file's SHA-256, hex.
pub fn sha256_of(path: &Path) -> Result<String> {
    let mut f =
        fs::File::open(path).map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(crate::hex::encode(&h.finalize()))
}

/// The unpacked files of a database IDA has open (`.id0` …).
const UNPACKED: &[&str] = &["id0", "id1", "id2", "nam", "til"];

/// A live IDA holds `idb`'s unpacked `.id0` (an exclusive `flock` while it
/// has the database open).
#[must_use]
pub fn held(idb: &Path) -> bool {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(idb.with_extension("id0"))
        .is_ok_and(|f| f.try_lock().is_err())
}

/// Move `files` into `<idb>.<why>-<secs>/`, which it makes: a folder that
/// is there holds an earlier copy, so the next second's name is taken.
fn aside_into(idb: &Path, why: &str, files: Vec<PathBuf>) -> Result<PathBuf> {
    let mut secs = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let dir = loop {
        let dir = idb.with_extension(format!("i64.{why}-{secs}"));
        match fs::create_dir(&dir) {
            Ok(()) => break dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => secs += 1,
            Err(e) => return Err(Error::Other(format!("create {}: {e}", dir.display()))),
        }
    };
    for p in files {
        fs::rename(&p, dir.join(p.file_name().unwrap_or_default()))
            .map_err(|e| Error::Other(format!("move {} aside: {e}", p.display())))?;
    }
    Ok(dir)
}

/// `idb`'s unpacked files that are there.
fn unpacked(idb: &Path) -> Vec<PathBuf> {
    UNPACKED
        .iter()
        .map(|ext| idb.with_extension(ext))
        .filter(|p| p.is_file())
        .collect()
}

/// Move `idb`'s unpacked files (no IDA holds them) into
/// `<idb>.<why>-<secs>/`: the next open reads the save. None: there were
/// none.
pub fn set_aside(idb: &Path, why: &str) -> Result<Option<PathBuf>> {
    let files = unpacked(idb);
    if files.is_empty() {
        return Ok(None);
    }
    aside_into(idb, why, files).map(Some)
}

/// Move the database itself aside (`.i64` and unpacked files) into
/// `<idb>.<why>-<secs>/` (`replaced`: by `open --fresh`).
pub fn move_aside(idb: &Path, why: &str) -> Result<PathBuf> {
    let mut files = unpacked(idb);
    files.extend(idb.is_file().then(|| idb.to_path_buf()));
    aside_into(idb, why, files)
}

/// Put what [`move_aside`] moved into `dir` back: the database that was to
/// replace it could not be made. False: something is in its place.
pub fn put_back(idb: &Path, dir: &Path) -> bool {
    if idb.exists() || held(idb) {
        return false;
    }
    for p in unpacked(idb) {
        let _ = fs::remove_file(p); // the failed one's
    }
    let Some(home) = idb.parent() else {
        return false;
    };
    let back = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .all(|e| fs::rename(e.path(), home.join(e.file_name())).is_ok());
    let _ = fs::remove_dir(dir);
    back && idb.is_file()
}

/// Delete what an open that began at `since` and failed unpacked beside
/// `idb` (no IDA holds it): IDA's reading of the save, which stays. Files
/// older than it are another's (IDA closed them unpacked), and stay.
pub fn drop_unpacked(idb: &Path, since: SystemTime) {
    if held(idb) {
        return;
    }
    // a file's time is the kernel's clock tick, a little behind
    let since = since - Duration::from_millis(20);
    for p in unpacked(idb) {
        if fs::metadata(&p)
            .and_then(|m| m.modified())
            .is_ok_and(|t| t >= since)
        {
            let _ = fs::remove_file(p);
        }
    }
}

/// Move `idb`'s save alone (not the unpacked files a live IDA may be
/// using) into `<idb>.<why>-<secs>/`.
pub fn save_aside(idb: &Path, why: &str) -> Result<PathBuf> {
    aside_into(idb, why, vec![idb.to_path_buf()])
}

/// Why rda set a copy aside, as its name says: `x.i64.crash-<secs>`.
pub const ASIDE: [&str; 3] = ["crash", "damaged", "replaced"];

/// A file or folder of some database in a store folder: a save (one
/// before it too), what IDA unpacked, or what rda set aside.
fn of_a_database(p: &Path) -> bool {
    let name = p
        .file_name()
        .map_or_default(|n| n.to_string_lossy().into_owned());
    is_idb(p)
        || name.ends_with(".i64.prev")
        || ASIDE.iter().any(|w| name.contains(&format!(".i64.{w}-")))
        || p.extension()
            .is_some_and(|x| UNPACKED.iter().any(|u| x.eq_ignore_ascii_case(u)))
}

/// What rda set aside beside `idb`: crashed processes' unsaved state
/// (`.crash-…`), databases `open --fresh` replaced (`.replaced-…`), saves
/// IDA could not open that the previous one replaced (`.damaged-…`).
#[must_use]
pub fn aside(idb: &Path) -> Vec<PathBuf> {
    let Some(name) = idb.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = idb
        .parent()
        .and_then(|d| fs::read_dir(d).ok())
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().is_some_and(|n| {
                let n = n.to_string_lossy();
                ASIDE.iter().any(|w| n.starts_with(&format!("{name}.{w}-")))
            })
        })
        .collect();
    out.sort();
    out
}

/// The save before `idb`'s last one, while it may be needed: `<idb>.prev`.
#[must_use]
pub fn prev(idb: &Path) -> PathBuf {
    idb.with_extension("i64.prev")
}

/// Keep `idb`'s save as [`prev`] before IDA writes a new one: a link (IDA
/// writes each save to a new file, so the link keeps this one), else a
/// copy. None: there is no save, or it could not be kept.
pub fn keep_prev(idb: &Path) -> Option<PathBuf> {
    if !idb.is_file() {
        return None;
    }
    let p = prev(idb);
    let _ = fs::remove_file(&p);
    if fs::hard_link(idb, &p).is_ok() || fs::copy(idb, &p).is_ok() {
        return Some(p);
    }
    let _ = fs::remove_file(&p); // a part of it is no save
    None
}

/// An IDA process that died on `idb` without saving leaves its unpacked
/// files, marked open (the B-tree's `isTreeOpen` byte, as ida-nexus reads
/// it). Moved aside into `<idb>.crash-<secs>/`, so IDA reopens the last
/// save and the unsaved state is kept; the directory. With no save, what is
/// there goes, marked or not: IDA takes it for a database it can't read,
/// and refuses to make one. None: nothing died there, or IDA has it open.
pub fn crashed_aside(idb: &Path) -> Result<Option<PathBuf>> {
    if held(idb) {
        return Ok(None);
    }
    if !idb.is_file() {
        return set_aside(idb, "crash");
    }
    let id0 = idb.with_extension("id0");
    let mut head = [0u8; 28];
    let open_marked = fs::File::open(&id0).is_ok_and(|mut f| {
        f.read_exact(&mut head).is_ok() && &head[19..28] == b"B-tree v2" && head[18] == 1
    });
    if !open_marked {
        return Ok(None);
    }
    set_aside(idb, "crash")
}

/// Bytes in a file or a directory tree.
#[must_use]
pub fn size_of(p: &Path) -> u64 {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => {
            fs::read_dir(p).map_or(0, |rd| rd.flatten().map(|e| size_of(&e.path())).sum())
        }
        Ok(m) => m.len(),
        Err(_) => 0,
    }
}

/// Delete a database rda made: its `.i64`, what IDA unpacked or left beside
/// it after a crash, and its directory once no database is left in it (the
/// copy of the binary goes with it). A kernelcache's kexts' database keeps
/// the kernel's beside it. Returns the bytes freed.
pub fn remove_idb(idb: &Path) -> Result<u64> {
    let root = root();
    let dir = idb.parent().unwrap_or(Path::new("/"));
    if dir.parent() != Some(root.as_path()) {
        return Err(Error::Usage(format!(
            "{} is not in rda's store ({}): rda deletes only the databases it made",
            idb.display(),
            root.display()
        )));
    }
    let mut freed = 0;
    for p in own_files(idb) {
        freed += size_of(&p);
        let r = if p.is_dir() {
            fs::remove_dir_all(&p)
        } else {
            fs::remove_file(&p)
        };
        r.map_err(|err| Error::Other(format!("{}: {err}", p.display())))?;
    }
    // another database's: one being analysed for the first time too, or set aside
    let left = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| of_a_database(&e.path()));
    if left {
        update_index(|index| index.exports.remove(&idb.display().to_string()).is_some());
    } else {
        freed += size_of(dir);
        fs::remove_dir_all(dir).map_err(|e| Error::Other(format!("{}: {e}", dir.display())))?;
        forget_folder(dir);
    }
    Ok(freed)
}

/// A line in `deleted.jsonl`, beside the databases' folder: what rda
/// deleted that can't be built again without IDA, when, by which command,
/// and the input it was of. A log that can't be written stops nothing.
pub fn log_deleted(kind: &str, path: &Path, input: Option<&Path>, size: u64, why: &str) {
    use std::io::Write;
    let line = serde_json::json!({
        "time": crate::render::local_time(SystemTime::now()),
        "command": crate::session::origin(),
        "kind": kind,
        "path": path,
        "size": size,
        "input": input,
        "why": why,
    });
    if let Some(dir) = root().parent()
        && let Ok(mut f) = fs::File::options()
            .create(true)
            .append(true)
            .open(dir.join("deleted.jsonl"))
    {
        let _ = f.write_all(format!("{line}\n").as_bytes()); // one write: two commands' lines don't mix
    }
}

/// A database's own files in its folder: the `.i64`, what IDA unpacked
/// beside it, its previous save and the copies set aside.
fn own_files(idb: &Path) -> Vec<PathBuf> {
    let stem = idb
        .file_name()
        .map_or_default(|n| n.to_string_lossy().trim_end_matches(".i64").to_string());
    let Some(dir) = idb.parent() else {
        return Vec::new();
    };
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name == format!("{stem}.i64")
                || name.starts_with(&format!("{stem}.i64."))
                || UNPACKED.iter().any(|x| name == format!("{stem}.{x}"))
        })
        .map(|e| e.path())
        .collect()
}

/// The bytes [`remove_idb`] frees, its folder's other files aside.
#[must_use]
pub fn own_bytes(idb: &Path) -> u64 {
    own_files(idb).iter().map(|p| size_of(p)).sum()
}

/// The long builds `persist.py` keeps past an IDA process (its `KINDS`):
/// the folder, the kind `rda prune` lists it as, what it is.
pub const KEPT: [(&str, &str, &str); 4] = [
    ("ctext", "c", "the C"),
    ("operands", "index", "the operands' index"),
    ("text", "index", "the instructions' text"),
    ("accesses", "index", "the functions' memory accesses"),
];

/// What tells one save of `idb` from another, as `persist.stamp` has it:
/// size, modification time (ns), inode (IDA writes each to a new file).
#[must_use]
pub fn save_stamp(idb: &Path) -> Option<serde_json::Value> {
    use std::os::unix::fs::MetadataExt;
    let md = fs::metadata(idb).ok()?;
    let ns = u64::try_from(md.mtime()).unwrap_or(0) * 1_000_000_000
        + u64::try_from(md.mtime_nsec()).unwrap_or(0);
    Some(serde_json::json!([md.size(), ns, md.ino()]))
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

/// Where rda notes the workspaces whose aliases it used: a file each,
/// named by its directory's hash and holding the directory, so that `-d
/// ALIAS` from another directory finds the alias.
fn workspaces_dir() -> PathBuf {
    crate::pkg::xdg("XDG_DATA_HOME", ".local/share").join("rda/workspaces")
}

/// Note the workspace in `dir` (once: a file that exists stays).
pub fn remember_workspace(dir: &Path) {
    let d = Sha256::digest(dir.as_os_str().as_encoded_bytes());
    let file = workspaces_dir().join(crate::hex::encode(&d[..8]));
    if file.exists() {
        return;
    }
    let _ = fs::create_dir_all(workspaces_dir());
    let _ = fs::write(&file, dir.as_os_str().as_encoded_bytes());
}

/// The workspaces noted, but those whose files are gone (their notes
/// deleted).
#[must_use]
pub fn workspaces() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(workspaces_dir())
        .into_iter()
        .flatten()
        .flatten()
    {
        let Ok(text) = fs::read_to_string(e.path()) else {
            continue;
        };
        let dir = PathBuf::from(text.trim_end_matches('\n'));
        if crate::workspace::files(&dir).is_empty() {
            let _ = fs::remove_file(e.path());
        } else {
            out.push(dir);
        }
    }
    out.sort();
    out
}

/// The names a database in the store answers to where no alias names it:
/// its file's stem (`dyld_shared_cache_arm64e.SkyLight`), a cache's image
/// or kext as the stem ends (`SkyLight`), a binary's name without its
/// extension (`firmware_12`).
#[must_use]
pub fn store_names(idb: &Path) -> Vec<String> {
    let Some(stem) = idb.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
        return Vec::new();
    };
    let mut out = vec![stem.clone()];
    // the folder is `<input's file name>-<hash>`
    let input = idb
        .parent()
        .and_then(Path::file_name)
        .and_then(|f| f.to_str())
        .and_then(|f| f.rsplit_once('-'))
        .map(|(name, _)| name.to_string());
    match input {
        Some(i) if stem.len() > i.len() + 1 && stem.starts_with(&format!("{i}.")) => {
            out.push(stem[i.len() + 1..].to_string());
        }
        _ => {
            if let Some((base, _)) = stem.rsplit_once('.')
                && !base.is_empty()
            {
                out.push(base.to_string());
            }
        }
    }
    out
}

/// A cache's image (or kext) database in the store that no open made yet
/// (`<store>/<cache>-<hash>/<cache>.<image>.i64`): the cache's input, the
/// open's option, and the image's name.
#[must_use]
pub fn unmade_image(idb: &Path) -> Option<(PathBuf, &'static str, String)> {
    if !is_idb(idb) || idb.exists() {
        return None;
    }
    let dir = idb.parent()?;
    if dir.parent() != Some(root().as_path()) {
        return None;
    }
    let (input, _) = dir.file_name()?.to_str()?.rsplit_once('-')?;
    let stem = idb.file_stem()?.to_str()?;
    let label = stem.strip_prefix(&format!("{input}."))?;
    let (kind, _) = CacheKind::of(&dir.join(input))?;
    let from = input_of(idb).map_or_else(|| dir.join(input), |i| i.path);
    Some((from, kind.flag(), label.to_string()))
}

/// Every database in the store.
#[must_use]
pub fn all() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(root()) {
        for e in rd.flatten() {
            if let Ok(inner) = fs::read_dir(e.path()) {
                for f in inner.flatten() {
                    if is_idb(&f.path()) {
                        out.push(f.path());
                    }
                }
            }
        }
    }
    out.sort();
    out
}

/// The store's copy of each binary it has a folder for.
#[must_use]
pub fn copies() -> Vec<PathBuf> {
    let folders = fs::read_dir(root()).into_iter().flatten().flatten();
    folders
        .filter_map(|e| {
            let folder = e.file_name().to_string_lossy().into_owned();
            let copy = e.path().join(folder.rsplit_once('-')?.0);
            copy.is_file().then_some(copy)
        })
        .collect()
}

/// Record that `dir`'s input was opened from `input` (written once).
fn remember_input(dir: &Path, input: &Path) {
    let Some(folder) = dir.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return;
    };
    let path = input.display().to_string();
    if load_index()
        .inputs
        .get(&folder)
        .is_some_and(|p| p.contains(&path))
    {
        return;
    }
    update_index(|index| {
        let paths = index.inputs.entry(folder).or_default();
        let new = !paths.contains(&path);
        if new {
            paths.push(path);
        }
        new
    });
}

/// Where a store database's input is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// A path it was opened from: one that still has it, if any.
    pub path: PathBuf,
    /// No path it was opened from holds those contents now (moved,
    /// deleted, or another build there).
    pub gone: bool,
}

/// The input a database in the store was made from. None: not in the
/// store, or rda has no record of its path.
#[must_use]
pub fn input_of(idb: &Path) -> Option<Input> {
    let dir = idb.parent()?;
    if dir.parent() != Some(root().as_path()) {
        return None;
    }
    let folder = dir.file_name()?.to_string_lossy().into_owned();
    let (_, sha8) = folder.rsplit_once('-')?;
    let index = load_index();
    let paths: Vec<String> = index.inputs.get(&folder).cloned().unwrap_or_default();
    let first = PathBuf::from(paths.first()?);
    let holds = |p: &Path| -> bool {
        if !p.is_file() {
            return false;
        }
        sha256_cached(p).is_ok_and(|s| s.starts_with(sha8))
    };
    Some(match paths.iter().map(PathBuf::from).find(|p| holds(p)) {
        Some(path) => Input { path, gone: false },
        None => Input {
            path: first,
            gone: true,
        },
    })
}

/// The bytes of `idb`'s previous save when it is a file of its own (not
/// a second name of the save).
#[must_use]
pub fn prev_bytes(idb: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let save = fs::metadata(idb).ok().map(|m| (m.dev(), m.ino()));
    fs::metadata(prev(idb))
        .ok()
        .filter(|m| m.is_file() && Some((m.dev(), m.ino())) != save)
        .map_or(0, |m| m.len())
}

/// The file whose time says when a command last used `idb`.
fn use_mark(idb: &Path) -> PathBuf {
    let mut p = idb.as_os_str().to_owned();
    p.push(".used");
    p.into()
}

/// A command uses `idb`, a database of the store: its mark is written
/// again once it is an hour old. A mark that can't be written stops
/// nothing: the last save counts.
pub fn mark_used(idb: &Path) {
    const FRESH: Duration = Duration::from_secs(3600);
    if idb.parent().and_then(Path::parent) != Some(root().as_path()) {
        return;
    }
    let mark = use_mark(idb);
    if modified(&mark).is_some_and(|t| t.elapsed().is_ok_and(|d| d < FRESH)) {
        return;
    }
    if let Ok(f) = fs::File::create(&mark) {
        let _ = f.set_modified(SystemTime::now());
    }
}

fn modified(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// When a command last used `idb`: its mark ([`mark_used`]) or its last
/// save, the later. A cache's base database counts the use of the
/// databases made from it, beside it.
#[must_use]
pub fn last_used(idb: &Path) -> Option<SystemTime> {
    let used = |idb: &Path| modified(idb).max(modified(&use_mark(idb)));
    let own = used(idb);
    if base_of(idb).is_none() {
        return own;
    }
    idb.parent()
        .and_then(|d| fs::read_dir(d).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| is_idb(&e.path()))
        .filter_map(|e| used(&e.path()))
        .chain(own)
        .max()
}

/// Store folders with nothing of a database's in them, untouched
/// for `age`: what a first open that failed left.
#[must_use]
pub fn empty_folders(age: Duration) -> Vec<PathBuf> {
    let now = SystemTime::now();
    let old = |m: &fs::Metadata| {
        m.modified()
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|d| d >= age)
    };
    let mut out = Vec::new();
    for e in fs::read_dir(root()).into_iter().flatten().flatten() {
        let dir = e.path();
        if !e.metadata().is_ok_and(|m| m.is_dir() && old(&m)) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let busy = rd
            .flatten()
            .any(|f| of_a_database(&f.path()) || !f.metadata().is_ok_and(|m| old(&m)));
        if !busy {
            out.push(dir);
        }
    }
    out.sort();
    out
}

/// Delete a store folder with no database in it; the bytes freed.
pub fn remove_folder(dir: &Path) -> Result<u64> {
    if dir.parent() != Some(root().as_path()) {
        return Err(Error::Usage(format!(
            "{} is not in rda's store ({})",
            dir.display(),
            root().display()
        )));
    }
    let freed = size_of(dir);
    fs::remove_dir_all(dir).map_err(|e| Error::Other(format!("{}: {e}", dir.display())))?;
    forget_folder(dir);
    Ok(freed)
}

/// Drop what the index records of a deleted folder: its inputs, and the
/// hashes of its input's paths that are gone too.
fn forget_folder(dir: &Path) {
    let Some(folder) = dir.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return;
    };
    update_index(|index| {
        let paths = index.inputs.remove(&folder).unwrap_or_default();
        for p in paths {
            if !Path::new(&p).exists() {
                index.files.remove(&p);
            }
        }
        let gone: Vec<String> = index
            .exports
            .keys()
            .filter(|i| Path::new(i).parent() == Some(dir))
            .cloned()
            .collect();
        for i in gone {
            index.exports.remove(&i);
        }
        true
    });
}

fn mtime_ns(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

/// Drop what the index records of what is gone: hashes of paths no
/// longer there that no store folder was made from, and the inputs of
/// folders deleted.
pub fn tidy_index() {
    update_index(|index| {
        let before = (index.files.len(), index.inputs.len(), index.exports.len());
        let root = root();
        index.inputs.retain(|folder, _| root.join(folder).is_dir());
        let named: std::collections::BTreeSet<String> =
            index.inputs.values().flatten().cloned().collect();
        index.files.retain(|p, e| {
            Path::new(p).exists() || named.contains(p) || {
                let name = Path::new(p)
                    .file_name()
                    .map_or_default(|n| n.to_string_lossy().into_owned());
                root.join(format!("{name}-{}", e.sha256.get(..8).unwrap_or("")))
                    .is_dir()
            }
        });
        index.exports.retain(|idb, _| Path::new(idb).is_file());
        (index.files.len(), index.inputs.len(), index.exports.len()) != before
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_set_aside_replaces_nothing_set_aside_before() {
        let dir = tempfile::tempdir().unwrap();
        let idb = dir.path().join("a.i64");
        // three in one second, or nearly
        for n in ["one", "two", "three"] {
            fs::write(&idb, n).unwrap();
            move_aside(&idb, "replaced").unwrap();
        }
        let kept: Vec<String> = aside(&idb)
            .iter()
            .map(|d| fs::read_to_string(d.join("a.i64")).unwrap())
            .collect();
        assert_eq!(kept, ["one", "two", "three"]);
    }

    #[test]
    fn a_file_that_cannot_be_made_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let to = dir.path().join("new/input");
        make(&to, |tmp| {
            fs::write(tmp, "half").unwrap();
            Err(Error::Other("no space left".into()))
        })
        .unwrap_err();
        assert_eq!(fs::read_dir(dir.path().join("new")).unwrap().count(), 0);
        make(&to, |tmp| {
            fs::write(tmp, "whole").unwrap();
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read_to_string(&to).unwrap(), "whole");
    }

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

    #[test]
    fn names_a_stored_database_answers_to() {
        let names = |p: &str| store_names(Path::new(p));
        assert_eq!(
            names("/s/dyld_shared_cache_arm64e-4f9bcfd0/dyld_shared_cache_arm64e.SkyLight.i64"),
            ["dyld_shared_cache_arm64e.SkyLight", "SkyLight"]
        );
        assert_eq!(
            names("/s/kc.km-659ec38e/kc.km.AppleJPEGDriver.i64"),
            ["kc.km.AppleJPEGDriver", "AppleJPEGDriver"]
        );
        assert_eq!(
            names("/s/firmware_12.macho-52a6e22d/firmware_12.macho.i64"),
            ["firmware_12.macho", "firmware_12"]
        );
        assert_eq!(names("/s/hello-1234abcd/hello.i64"), ["hello"]);
    }
}
