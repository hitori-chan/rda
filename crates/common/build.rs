//! `matching::ID`: a hash of the matcher's sources.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        if e.path().is_dir() {
            walk(&e.path(), out);
        } else {
            out.push(e.path());
        }
    }
}

fn main() {
    println!("cargo::rerun-if-changed=src/matching");
    let mut files = Vec::new();
    walk(Path::new("src/matching"), &mut files);
    files.sort();
    let mut hash = DefaultHasher::new();
    for f in &files {
        f.hash(&mut hash);
        std::fs::read(f).unwrap().hash(&mut hash);
    }
    println!(
        "cargo::rustc-env=RDA_COMMON_MATCHING={:016x}",
        hash.finish()
    );
}
