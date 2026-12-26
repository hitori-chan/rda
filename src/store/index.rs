//! What rda remembers of the files it has seen: their hashes by size and
//! time, the file each database was made of, and its last export.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::root;
use crate::error::{Error, Result};

#[derive(Serialize, Deserialize, Default)]
pub(super) struct Index {
    /// The hashes of the files rda hashed, by path (a cache: a file that
    /// changes gets its new hash).
    pub(super) files: BTreeMap<String, Entry>,
    /// The paths each store folder's input was opened from: what `ls`
    /// and `prune --gone` look for.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    inputs: BTreeMap<String, Vec<String>>,
    /// The file each database's last `rda export --out` wrote, by `.i64`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) exports: BTreeMap<String, String>,
}

pub(super) fn load_index() -> Index {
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
pub(super) fn update_index(change: impl FnOnce(&mut Index) -> bool) {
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
pub(super) struct Entry {
    size: u64,
    mtime_ns: u128,
    /// The inode, and its last change (ns): another file put there with
    /// the same size and time (`cp -p`) is another file.
    inode: u64,
    ctime_ns: i128,
    pub(super) sha256: String,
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
pub(super) fn sha256_cached(path: &Path) -> Result<String> {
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

/// Record that `dir`'s input was opened from `input` (written once).
pub(super) fn remember_input(dir: &Path, input: &Path) {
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

/// Drop what the index records of a deleted folder: its inputs, and the
/// hashes of its input's paths that are gone too.
pub(super) fn forget_folder(dir: &Path) {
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
