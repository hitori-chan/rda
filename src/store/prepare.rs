//! What IDA opens, put beside a new database: the input, a slice of it, a
//! cache's files.

use std::fs;
use std::path::Path;

use super::{CacheKind, Db};
use crate::error::{Error, Result};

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
