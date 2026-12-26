//! What there is: every stored database, by which names, and the workspaces
//! used.

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{CacheKind, input_of, is_idb, root};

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

#[cfg(test)]
mod tests {
    use super::*;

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
