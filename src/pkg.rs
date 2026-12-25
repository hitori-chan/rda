//! The in-IDA package: `python/rda` embedded by `build.rs`, written once
//! to `$XDG_CACHE_HOME/rda/py/<hash>/rda_<hash>/`, imported once per IDA
//! process and kept in `sys.modules`. Each call sends only its request.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

include!(concat!(env!("OUT_DIR"), "/py_files.rs"));

/// The module name: `rda_<hash>`.
#[must_use]
pub fn module() -> String {
    format!("rda_{PY_HASH}")
}

/// `$XDG_CACHE_HOME/rda` (absolute only), else `~/.cache/rda`.
#[must_use]
pub fn cache_dir() -> PathBuf {
    xdg("XDG_CACHE_HOME", ".cache").join("rda")
}

/// One writer of `file` at a time: a lock on its folder, held until it is
/// dropped. None: the folder can't be locked, and the write goes on without.
#[must_use]
pub fn lock(file: &std::path::Path) -> Option<std::fs::File> {
    let dir = file.parent()?;
    std::fs::create_dir_all(dir).ok()?;
    let f = std::fs::File::open(dir).ok()?;
    f.lock().ok()?;
    Some(f)
}

/// An XDG base directory: the variable when it is absolute, else
/// `~/<fallback>` (the spec ignores relative values).
#[must_use]
pub fn xdg(var: &str, fallback: &str) -> PathBuf {
    match std::env::var_os(var).map(PathBuf::from) {
        Some(p) if p.is_absolute() => p,
        _ => home().join(fallback),
    }
}

#[must_use]
pub fn home() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from)
}

/// Now, in nanoseconds: with the process's number, a name of its own.
#[must_use]
pub fn nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

/// The directory to put on `sys.path`, with the package installed in it.
pub fn install() -> Result<PathBuf> {
    let root = cache_dir().join("py").join(PY_HASH);
    let pkg = root.join(module());
    if pkg.join("__init__.py").is_file() {
        return Ok(root);
    }
    fs::create_dir_all(&root).map_err(|e| io(&root, &e))?;
    // Write a private copy, then rename it into place: another rda racing
    // us either wins the rename or finds the finished package.
    let tmp = root.join(format!(".tmp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    for (rel, text) in PY_FILES {
        let p = tmp.join(rel);
        if let Some(d) = p.parent() {
            fs::create_dir_all(d).map_err(|e| io(d, &e))?;
        }
        fs::write(&p, text).map_err(|e| io(&p, &e))?;
    }
    if fs::rename(&tmp, &pkg).is_err() {
        let _ = fs::remove_dir_all(&tmp);
        if !pkg.join("__init__.py").is_file() {
            return Err(Error::Other(format!(
                "cannot install the IDA package in {}",
                pkg.display()
            )));
        }
    }
    Ok(root)
}

fn io(p: &Path, e: &std::io::Error) -> Error {
    Error::Other(format!("{}: {e}", p.display()))
}

/// Python that imports the package (once per IDA process) and runs one
/// request; the value of its last line is the reply.
#[must_use]
pub fn bootstrap(root: &Path, request: &str) -> String {
    let m = module();
    // A JSON string is a valid Python string literal (Rust's `{:?}` is not:
    // `\u{…}`).
    let lit = |s: &str| serde_json::to_string(s).unwrap_or_default();
    format!(
        "import sys\nm = sys.modules.get({m:?})\nif m is None:\n    sys.path.insert(0, {root})\n    import {m} as m\nm.call({request})\n",
        root = lit(&root.display().to_string()),
        request = lit(request),
    )
}
