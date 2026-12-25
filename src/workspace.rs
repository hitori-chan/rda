//! The workspace: `.rda.toml`, found in the current directory or a parent,
//! and `.rda.local.toml` beside it, read on top of it. The `[db]` table
//! maps aliases to binaries or databases (paths relative to the file), to
//! a kernelcache with the kexts loaded beside the kernel, or to a dyld
//! shared cache with images loaded, and names the default:
//!
//! ```toml
//! [db]
//! default = "kext"
//! kext = "kexts/AGXG15C_1483.macho"
//! AGXG15C = { kernelcache = "kc/kc1483_mac15j.km", kext = "com.apple.AGXG15C" }
//! BiometricSupport = { dyld_cache = "dsc/dyld_shared_cache_arm64e", image = "/System/…/BiometricSupport" }
//! ```
//!
//! What `open` and `use` record goes in one of them (`alias_file`): a
//! `.rda.toml` git tracks, shared, stays as it is.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Error, Result};

pub const FILE: &str = ".rda.toml";
/// The workspace's own part, beside `.rda.toml`: same keys, read on top.
pub const LOCAL: &str = ".rda.local.toml";

/// What an alias names: a file (a binary, an `.i64`, a cache alone), or
/// a cache and the images loaded beside its base (a kernelcache's kexts by
/// bundle id, a dyld shared cache's images by install path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: PathBuf,
    pub images: Vec<String>,
    /// A fat Mach-O's slice (`open --arch`); None: the file as IDA opens it.
    pub arch: Option<String>,
}

impl Entry {
    #[must_use]
    pub fn file(path: PathBuf) -> Entry {
        Entry {
            path,
            images: Vec::new(),
            arch: None,
        }
    }
}

/// A fat file's slice in `.rda.toml`: `{ file = PATH, arch = ARCH }`.
const SLICE: (&str, &str) = ("file", "arch");

/// A cache's keys in `.rda.toml`: the file's, and its images'.
const CACHES: &[(&str, &str)] = &[("kernelcache", "kext"), ("dyld_cache", "image")];

#[derive(Debug, Default)]
pub struct Workspace {
    /// The directory holding its files, if there is one.
    pub dir: Option<PathBuf>,
    /// `.rda.toml`, then `.rda.local.toml`: those that exist.
    pub files: Vec<PathBuf>,
    /// alias → what it names (absolute paths), in file order; one in
    /// `.rda.local.toml` replaces `.rda.toml`'s of the same name.
    pub dbs: Vec<(String, Entry)>,
    pub default: Option<String>,
}

/// The nearest directory at or above `dir` with a `.rda.toml` or a
/// `.rda.local.toml`. One made to be shared (`/tmp`: anybody writes there,
/// and only its owner deletes a file) counts only as `dir` itself: a file
/// there is no workspace of what others keep below.
#[must_use]
pub fn find(dir: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let shared =
        |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o1002 == 0o1002);
    dir.ancestors()
        .filter(|p| p.join(FILE).is_file() || p.join(LOCAL).is_file())
        .find(|p| *p == dir || !shared(p))
        .map(Path::to_path_buf)
}

/// The files of the workspace in `dir` that exist, `.rda.toml` first.
#[must_use]
pub fn files(dir: &Path) -> Vec<PathBuf> {
    [FILE, LOCAL]
        .iter()
        .map(|f| dir.join(f))
        .filter(|f| f.is_file())
        .collect()
}

/// git tracks `file` (false without git, or outside a repository).
#[must_use]
pub fn tracked(file: &Path) -> bool {
    git(file, &["ls-files", "--error-unmatch", "--"])
}

/// git ignores `file` (false without git, or outside a repository).
#[must_use]
pub fn ignored(file: &Path) -> bool {
    git(file, &["check-ignore", "-q", "--"])
}

/// `git -C DIR ARGS NAME` succeeded, for `file` as DIR/NAME.
fn git(file: &Path, args: &[&str]) -> bool {
    let (Some(dir), Some(name)) = (file.parent(), file.file_name()) else {
        return false;
    };
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .arg(name)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The main worktree's directory for `dir`, one in a linked worktree (`git
/// worktree add`: its `.git` is a file naming the main one's). None
/// elsewhere, in a submodule too.
fn main_worktree(dir: &Path) -> Option<PathBuf> {
    let root = dir.ancestors().find(|d| d.join(".git").exists())?;
    let text = std::fs::read_to_string(root.join(".git")).ok()?;
    let git = root.join(text.strip_prefix("gitdir:")?.trim());
    let common = std::fs::read_to_string(git.join("commondir")).ok()?;
    let common = std::fs::canonicalize(git.join(common.trim())).ok()?;
    // a bare repository has no worktree of its own
    let main = common.parent().filter(|_| common.ends_with(".git"))?;
    Some(main.join(dir.strip_prefix(root).ok()?))
}

/// The file an alias in `base`'s workspace names. A binary git doesn't
/// track is in the main worktree alone: a linked one's `.rda.toml` means
/// that one, where the file is (or was, while the store has its copy).
fn named(base: &Path, file: &str) -> PathBuf {
    let here = base.join(file);
    if Path::new(file).is_absolute() || here.exists() || crate::store::known(&here) {
        return here;
    }
    main_worktree(base)
        .map(|m| m.join(file))
        .filter(|there| there.exists() || crate::store::known(there))
        .unwrap_or(here)
}

impl Workspace {
    /// The workspace in `dir` (None: none): its files' `[db]` tables.
    pub fn load(dir: Option<PathBuf>) -> Result<Workspace> {
        let Some(dir) = dir else {
            return Ok(Workspace::default());
        };
        let mut ws = Workspace {
            files: files(&dir),
            dir: Some(dir),
            ..Workspace::default()
        };
        for f in ws.files.clone() {
            ws.read(&f)?;
        }
        Ok(ws)
    }

    /// `f`'s `[db]` on top of what is read already.
    fn read(&mut self, f: &Path) -> Result<()> {
        let t = crate::config::read_table(f)?;
        let base = f.parent().unwrap_or(Path::new("/")).to_path_buf();
        let bad = |k: &str| {
            Error::Config(format!(
                "{}: db.{k} must be a path, {{ kernelcache = PATH, kext = BUNDLE }}, {{ dyld_cache = PATH, image = INSTALL_PATH }} or {{ file = PATH, arch = ARCH }}",
                f.display()
            ))
        };
        let Some(db) = t.get("db") else {
            return Ok(());
        };
        let table = db
            .as_table()
            .ok_or_else(|| Error::Config(format!("{}: [db] must be a table", f.display())))?;
        for (k, v) in table {
            if k == "default" {
                self.default = Some(v.as_str().ok_or_else(|| bad(k))?.to_string());
                continue;
            }
            let entry = match v {
                toml::Value::String(s) => Entry::file(named(&base, s)),
                toml::Value::Table(t) if t.contains_key(SLICE.0) => {
                    let (Some(file), Some(arch)) = (
                        t.get(SLICE.0).and_then(toml::Value::as_str),
                        t.get(SLICE.1).and_then(toml::Value::as_str),
                    ) else {
                        return Err(bad(k));
                    };
                    Entry {
                        path: named(&base, file),
                        images: Vec::new(),
                        arch: Some(arch.to_string()),
                    }
                }
                toml::Value::Table(t) => {
                    let (file, images) = CACHES
                        .iter()
                        .find_map(|(f, i)| Some((t.get(*f)?.as_str()?, t.get(*i))))
                        .ok_or_else(|| bad(k))?;
                    let images = match images {
                        Some(toml::Value::String(s)) => vec![s.clone()],
                        Some(toml::Value::Array(a)) => a
                            .iter()
                            .map(|x| x.as_str().map(str::to_string).ok_or_else(|| bad(k)))
                            .collect::<Result<_>>()?,
                        _ => return Err(bad(k)),
                    };
                    Entry {
                        path: named(&base, file),
                        images,
                        arch: None,
                    }
                }
                _ => return Err(bad(k)),
            };
            match self.dbs.iter_mut().find(|(a, _)| a == k) {
                Some(slot) => slot.1 = entry,
                None => self.dbs.push((k.clone(), entry)),
            }
        }
        Ok(())
    }

    /// The file `open` and `use` record aliases and the default in:
    /// `.rda.local.toml` when it exists or git tracks `.rda.toml` (shared,
    /// it stays as it is), else `.rda.toml`; in `cwd` without a workspace.
    #[must_use]
    pub fn alias_file(&self, cwd: &Path) -> PathBuf {
        let dir = self.dir.as_deref().unwrap_or(cwd);
        let local = dir.join(LOCAL);
        if local.is_file() || tracked(&dir.join(FILE)) {
            local
        } else {
            dir.join(FILE)
        }
    }

    /// `.rda.toml`, where `cfg --local` writes settings; in `cwd` without
    /// a workspace.
    #[must_use]
    pub fn shared_file(&self, cwd: &Path) -> PathBuf {
        self.dir.as_deref().unwrap_or(cwd).join(FILE)
    }

    #[must_use]
    pub fn alias(&self, name: &str) -> Option<&Entry> {
        self.dbs.iter().find(|(k, _)| k == name).map(|(_, e)| e)
    }

    /// The alias a new database gets: from its name ([`alias_for`]), with
    /// a number when that names another file here that is there still.
    #[must_use]
    pub fn free_alias(&self, entry: &Entry) -> String {
        let first = alias_for(entry);
        let taken = |a: &str| self.alias(a).is_some_and(|e| e.path.exists());
        if !taken(&first) {
            return first;
        }
        (2..)
            .map(|n| format!("{first}_{n}"))
            .find(|a| !taken(a))
            .unwrap_or(first)
    }

    /// The alias naming `entry` (the same file, the same images), if any.
    #[must_use]
    pub fn alias_of(&self, entry: &Entry) -> Option<&str> {
        let canon = std::fs::canonicalize(&entry.path).ok();
        self.dbs
            .iter()
            .find(|(_, e)| {
                canon.is_some()
                    && std::fs::canonicalize(&e.path).ok() == canon
                    && e.images == entry.images
                    && e.arch == entry.arch
            })
            .map(|(k, _)| k.as_str())
    }
}

/// Whether an alias becomes the workspace's default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Default {
    Keep,
    /// If the file names none by now (another command may just have).
    IfNone,
    Set,
}

/// Record `alias = entry` in `file` (creating it), and make it the default
/// as `default` says. The rest of the file stays as it was: comments,
/// order, fold rules. Whether the file changed: one that already says so
/// is not written.
pub fn add(file: &Path, alias: &str, entry: &Entry, default: Default) -> Result<bool> {
    if alias == "default" {
        return Err(Error::Usage(
            "an alias can't be `default`: that key of [db] names the default database".into(),
        ));
    }
    let _one = crate::pkg::lock(file);
    put(file, alias, entry, default)
}

/// `add` under an alias of its own, chosen from the workspace as it is by
/// now: another `open` may have taken one since this command read it.
/// The alias, and whether the file changed.
pub fn add_new(file: &Path, entry: &Entry, default: Default) -> Result<(String, bool)> {
    let _one = crate::pkg::lock(file);
    let now = Workspace::load(file.parent().map(Path::to_path_buf))?;
    let alias = now
        .alias_of(entry)
        .map_or_else(|| now.free_alias(entry), str::to_string);
    let changed = put(file, &alias, entry, default)?;
    Ok((alias, changed))
}

/// `add`, with `file` locked.
fn put(file: &Path, alias: &str, entry: &Entry, default: Default) -> Result<bool> {
    let before = std::fs::read_to_string(file).ok();
    let mut doc = crate::config::read_doc(file)?;
    let base = file.parent().unwrap_or(Path::new("/"));
    let rel = entry
        .path
        .strip_prefix(base)
        .map_or_else(|_| entry.path.clone(), Path::to_path_buf)
        .display()
        .to_string();
    let db = doc
        .entry("db")
        .or_insert(toml_edit::table())
        .as_table_like_mut()
        .ok_or_else(|| Error::Config(format!("{}: [db] must be a table", file.display())))?;
    let value: toml_edit::Value = if let Some(arch) = &entry.arch {
        let mut t = toml_edit::InlineTable::new();
        t.insert(SLICE.0, rel.into());
        t.insert(SLICE.1, arch.as_str().into());
        t.into()
    } else if entry.images.is_empty() {
        rel.into()
    } else {
        let (file_key, image_key) = match crate::store::CacheKind::of(&entry.path) {
            Some((crate::store::CacheKind::Dyld, _)) => CACHES[1],
            _ => CACHES[0],
        };
        let mut t = toml_edit::InlineTable::new();
        t.insert(file_key, rel.into());
        let images: toml_edit::Value = if entry.images.len() == 1 {
            entry.images[0].as_str().into()
        } else {
            entry.images.iter().collect::<toml_edit::Array>().into()
        };
        t.insert(image_key, images);
        t.into()
    };
    // a new file names the default first, as the docs write it
    if default == Default::Set || (default == Default::IfNone && db.get("default").is_none()) {
        crate::config::set_value(db, "default", alias);
    }
    // one that names it already, from the main worktree's files too, stays
    let mut was = Workspace::default();
    if was.read(file).is_err() || was.alias_of(entry) != Some(alias) {
        crate::config::set_value(db, alias, value);
    }
    if before.as_deref() == Some(doc.to_string().as_str()) {
        return Ok(false);
    }
    crate::config::write_doc(file, &doc)?;
    Ok(true)
}

/// Make `alias` the default in `file` (creating it).
pub fn set_default(file: &Path, alias: &str) -> Result<()> {
    let _one = crate::pkg::lock(file);
    let mut doc = crate::config::read_doc(file)?;
    let db = doc
        .entry("db")
        .or_insert(toml_edit::table())
        .as_table_like_mut()
        .ok_or_else(|| Error::Config(format!("{}: [db] must be a table", file.display())))?;
    crate::config::set_value(db, "default", alias);
    crate::config::write_doc(file, &doc)
}

/// Forget `alias` in `file`, and the default when it was that: whether
/// `file` had it (one without it is not written).
pub fn remove(file: &Path, alias: &str) -> Result<bool> {
    if !file.is_file() {
        return Ok(false);
    }
    let _one = crate::pkg::lock(file);
    let mut doc = crate::config::read_doc(file)?;
    let Some(db) = doc
        .get_mut("db")
        .and_then(toml_edit::Item::as_table_like_mut)
    else {
        return Ok(false);
    };
    let had = db.remove(alias).is_some();
    let was_default = db.get("default").and_then(toml_edit::Item::as_str) == Some(alias);
    if was_default {
        db.remove("default");
    }
    if had || was_default {
        if db.is_empty() && only_db(&doc) && !tracked(file) {
            // it held the aliases alone: nothing is left to keep
            std::fs::remove_file(file)
                .map_err(|e| Error::Config(format!("{}: {e}", file.display())))?;
        } else {
            crate::config::write_doc(file, &doc)?;
        }
    }
    Ok(had)
}

/// The file says nothing but `[db]`: no other key, table or comment.
fn only_db(doc: &toml_edit::DocumentMut) -> bool {
    let mut rest = doc.clone();
    rest.remove("db");
    rest.to_string().trim().is_empty()
        && doc
            .get("db")
            .and_then(toml_edit::Item::as_table)
            .is_none_or(|t| {
                let d = t.decor();
                [d.prefix(), d.suffix()].iter().all(|x| {
                    x.and_then(|r| r.as_str())
                        .is_none_or(|r| r.trim().is_empty())
                })
            })
}

/// An alias from a file name (`AGXG15C_1483.macho` → `AGXG15C_1483`), or
/// for a cache's images the first one's last part: a kext's
/// (`com.apple.AGXG15C` → `AGXG15C`), a dyld shared cache's image's
/// (`/usr/lib/libobjc.A.dylib` → `libobjc_A`).
#[must_use]
pub fn alias_for(entry: &Entry) -> String {
    let stem = match entry.images.first() {
        Some(i) if i.contains('/') => {
            let last = crate::dsc::short(i);
            last.trim_suffix(".dylib").to_string()
        }
        Some(k) => k.rsplit('.').next().unwrap_or(k).to_string(),
        None => {
            let s = entry
                .path
                .file_stem()
                .map_or_default(|s| s.to_string_lossy());
            let s = s.trim_suffix(".macho");
            match &entry.arch {
                Some(a) => format!("{s}_{a}"), // main.bin's arm64 slice: main_arm64
                None => s.to_string(),
            }
        }
    };
    let a: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    // `default` is [db]'s key for the default database
    if a.is_empty() || a == "default" {
        "db".into()
    } else {
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_then_load() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join(FILE);
        add(
            &f,
            "kext",
            &Entry::file(d.path().join("kexts/a.macho")),
            Default::Set,
        )
        .unwrap();
        add(&f, "other", &Entry::file(d.path().join("b")), Default::Keep).unwrap();
        // the same again changes nothing, and the file is not written
        let mtime = || std::fs::metadata(&f).unwrap().modified().unwrap();
        let before = mtime();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(!add(&f, "other", &Entry::file(d.path().join("b")), Default::Keep).unwrap());
        assert_eq!(mtime(), before);
        assert!(add(&f, "other", &Entry::file(d.path().join("b")), Default::Set).unwrap());
        assert!(
            add(
                &f,
                "kext",
                &Entry::file(d.path().join("kexts/a.macho")),
                Default::Set
            )
            .unwrap()
        );
        let kc = Entry {
            path: d.path().join("kc/k.km"),
            images: vec!["com.apple.AGXG15C".into()],
            arch: None,
        };
        add(&f, "AGXG15C", &kc, Default::Keep).unwrap();
        let ws = Workspace::load(find(d.path())).unwrap();
        assert_eq!(ws.default.as_deref(), Some("kext"));
        assert_eq!(ws.alias("other").unwrap().path, d.path().join("b"));
        assert_eq!(ws.alias("AGXG15C"), Some(&kc));
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.contains("\"kexts/a.macho\""), "{text}");
        assert!(text.contains("kernelcache = \"kc/k.km\""), "{text}");
    }

    #[test]
    fn a_file_left_with_no_alias_goes() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join(FILE);
        add(&f, "a", &Entry::file(d.path().join("a")), Default::Set).unwrap();
        add(&f, "b", &Entry::file(d.path().join("b")), Default::Keep).unwrap();
        assert!(remove(&f, "a").unwrap());
        assert!(f.is_file());
        assert!(remove(&f, "b").unwrap());
        assert!(!f.exists(), "an empty [db] alone stays no longer");
        // a setting, or a comment someone wrote, keeps it
        for text in ["limit = 5\n[db]\na = \"a\"\n", "# mine\n[db]\na = \"a\"\n"] {
            std::fs::write(&f, text).unwrap();
            assert!(remove(&f, "a").unwrap());
            assert!(f.is_file(), "{text}");
        }
    }

    #[test]
    fn edits_keep_the_rest_of_the_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join(FILE);
        let text = r#"# the AGX work
limit = 200   # rows

[db]
default = "kext"   # the one I use
kext = "kexts/a.macho"

# RTKit's lock, inlined everywhere
[[fold]]
name = "lock"
match = """
$a = $l & 3;
if ( $b != $a )
  lock_slow();
"""
replace = "lock(&$l);"
"#;
        std::fs::write(&f, text).unwrap();
        add(
            &f,
            "fw",
            &Entry::file(d.path().join("fw.macho")),
            Default::Set,
        )
        .unwrap();
        let kc = Entry {
            path: d.path().join("kc.km"),
            images: vec!["com.apple.A".into(), "com.apple.B".into()],
            arch: None,
        };
        add(&f, "kc", &kc, Default::Keep).unwrap();
        let got = std::fs::read_to_string(&f).unwrap();
        for kept in [
            "# the AGX work\nlimit = 200   # rows\n",
            "default = \"fw\"   # the one I use\n",
            "# RTKit's lock, inlined everywhere\n[[fold]]",
            "match = \"\"\"\n$a = $l & 3;\nif ( $b != $a )\n  lock_slow();\n\"\"\"",
            "kc = { kernelcache = \"kc.km\", kext = [\"com.apple.A\", \"com.apple.B\"] }",
        ] {
            assert!(got.contains(kept), "{kept:?} in {got}");
        }
        let ws = Workspace::load(Some(d.path().to_path_buf())).unwrap();
        assert_eq!(ws.default.as_deref(), Some("fw"));
        assert_eq!(ws.alias("kc"), Some(&kc));
        assert!(remove(&f, "fw").unwrap());
        let got = std::fs::read_to_string(&f).unwrap();
        assert!(
            !got.contains("fw") && got.contains("# RTKit's lock"),
            "{got}"
        );
        // a new file: the default first, then the alias
        let g = d.path().join("new").join(FILE);
        std::fs::create_dir_all(g.parent().unwrap()).unwrap();
        add(&g, "x", &Entry::file(d.path().join("new/x")), Default::Set).unwrap();
        assert_eq!(
            std::fs::read_to_string(&g).unwrap(),
            "[db]\ndefault = \"x\"\nx = \"x\"\n"
        );
    }

    #[test]
    fn a_bad_entry_says_what_it_takes() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join(FILE);
        std::fs::write(&f, "[db]\nx = { kext = \"a\" }\n").unwrap();
        let e = Workspace::load(Some(d.path().to_path_buf()))
            .unwrap_err()
            .to_string();
        assert!(e.contains("kernelcache = PATH"), "{e}");
    }

    #[test]
    fn aliases_from_names() {
        assert_eq!(
            alias_for(&Entry::file("/x/AGXG15C_1483.macho".into())),
            "AGXG15C_1483"
        );
        assert_eq!(alias_for(&Entry::file("lib.so.1".into())), "lib_so");
        let kc = Entry {
            path: "/k.km".into(),
            images: vec!["com.apple.AGXG15C".into()],
            arch: None,
        };
        assert_eq!(alias_for(&kc), "AGXG15C");
        let dyld = |image: &str| Entry {
            path: "/dsc/dyld_shared_cache_arm64e".into(),
            images: vec![image.into()],
            arch: None,
        };
        assert_eq!(
            alias_for(&dyld(
                "/System/Library/PrivateFrameworks/BiometricSupport.framework/Versions/A/BiometricSupport"
            )),
            "BiometricSupport"
        );
        assert_eq!(alias_for(&dyld("/usr/lib/libobjc.A.dylib")), "libobjc_A");
    }

    #[test]
    fn a_dyld_caches_images() {
        // written under its own keys, read back
        let d = tempfile::tempdir().unwrap();
        let top = d.path().join("dsc/dyld_shared_cache_arm64e");
        std::fs::create_dir_all(top.parent().unwrap()).unwrap();
        std::fs::write(&top, b"dyld_v1  arm64e\0").unwrap();
        let f = d.path().join(FILE);
        let e = Entry {
            path: top,
            images: vec!["/usr/lib/libobjc.A.dylib".into()],
            arch: None,
        };
        add(&f, "objc", &e, Default::Keep).unwrap();
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            text.contains(
                "objc = { dyld_cache = \"dsc/dyld_shared_cache_arm64e\", image = \"/usr/lib/libobjc.A.dylib\" }"
            ),
            "{text}"
        );
        assert_eq!(
            Workspace::load(Some(d.path().to_path_buf()))
                .unwrap()
                .alias("objc"),
            Some(&e)
        );
    }

    #[test]
    fn the_local_file_reads_on_top() {
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            d.path().join(FILE),
            "[db]\ndefault = \"a\"\na = \"a.macho\"\nb = \"old.macho\"\n",
        )
        .unwrap();
        std::fs::write(
            d.path().join(LOCAL),
            "[db]\ndefault = \"b\"\nb = \"b.macho\"\nc = \"c.macho\"\n",
        )
        .unwrap();
        assert_eq!(find(&sub).as_deref(), Some(d.path()));
        let ws = Workspace::load(find(&sub)).unwrap();
        assert_eq!(ws.files.len(), 2);
        assert_eq!(ws.default.as_deref(), Some("b"));
        let names: Vec<&str> = ws.dbs.iter().map(|(a, _)| a.as_str()).collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert_eq!(ws.alias("b").unwrap().path, d.path().join("b.macho"));
        // a local file alone makes a workspace too
        std::fs::remove_file(d.path().join(FILE)).unwrap();
        assert_eq!(find(&sub).as_deref(), Some(d.path()));
        // an alias a file doesn't have: nothing written, nothing made
        let none = d.path().join("none").join(LOCAL);
        assert!(!remove(&none, "a").unwrap());
        assert!(!none.exists());
    }

    #[test]
    fn a_file_in_a_shared_directory_is_for_it_alone() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let mode = |m| std::fs::set_permissions(d.path(), PermissionsExt::from_mode(m)).unwrap();
        let sub = d.path().join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(d.path().join(FILE), "limit = 5\n").unwrap();
        assert_eq!(find(&sub).as_deref(), Some(d.path()));
        mode(0o777); // a drive without permissions, or umask 0: a project's all the same
        assert_eq!(find(&sub).as_deref(), Some(d.path()));
        mode(0o1777); // as /tmp
        assert_eq!(find(&sub), None);
        assert_eq!(find(d.path()).as_deref(), Some(d.path()));
        mode(0o700);
    }

    #[test]
    fn aliases_go_beside_a_tracked_file() {
        let d = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(d.path())
                    .args(args)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
            );
        };
        let ws = || Workspace::load(find(d.path())).unwrap();
        // no workspace, then an untracked one: .rda.toml
        assert_eq!(ws().alias_file(d.path()), d.path().join(FILE));
        std::fs::write(d.path().join(FILE), "limit = 5\n").unwrap();
        git(&["init", "-q"]);
        assert_eq!(ws().alias_file(d.path()), d.path().join(FILE));
        assert!(!tracked(&d.path().join(FILE)));
        // tracked: .rda.local.toml, ignored or not
        git(&["add", FILE]);
        assert!(tracked(&d.path().join(FILE)));
        assert_eq!(ws().alias_file(d.path()), d.path().join(LOCAL));
        assert!(!ignored(&d.path().join(LOCAL)));
        std::fs::write(d.path().join(".gitignore"), ".rda.local.toml\n").unwrap();
        assert!(ignored(&d.path().join(LOCAL)));
        // one that exists takes them, tracked or not
        git(&["rm", "-q", "--cached", FILE]);
        std::fs::write(d.path().join(LOCAL), "").unwrap();
        assert_eq!(ws().alias_file(d.path()), d.path().join(LOCAL));
        assert_eq!(ws().shared_file(d.path()), d.path().join(FILE));
    }
}
