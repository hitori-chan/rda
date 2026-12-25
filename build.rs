//! Embed the in-IDA package (`python/rda/**/*.py`) in the binary, with a
//! hash of its contents: rda installs it as `rda_<hash>`, so an upgraded
//! rda never talks to an older copy still loaded in a running IDA.

use std::fmt::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("python/rda").flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n != "__pycache__") {
                walk(&p, out);
            }
        } else if p.extension().is_some_and(|x| x == "py") {
            out.push(p);
        }
    }
}

fn main() {
    println!("cargo::rerun-if-changed=python");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("python/rda");
    let mut files = Vec::new();
    walk(&root, &mut files);
    files.sort();
    let mut hash = Sha256::new();
    let mut out = String::from("pub const PY_FILES: &[(&str, &str)] = &[\n");
    for p in &files {
        let rel = p
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        hash.update(rel.as_bytes());
        hash.update([0]);
        hash.update(std::fs::read(p).unwrap());
        hash.update([0]);
        writeln!(
            out,
            "    ({rel:?}, include_str!({:?})),",
            p.display().to_string()
        )
        .unwrap();
    }
    out.push_str("];\n");
    let digest = hash.finalize();
    let hex: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
    writeln!(out, "pub const PY_HASH: &str = {hex:?};").unwrap();
    let dest = Path::new(&std::env::var("OUT_DIR").unwrap()).join("py_files.rs");
    std::fs::write(dest, out).unwrap();
}
