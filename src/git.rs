//! What a git repository says of a file, read from the repository's own
//! files. git itself isn't run: it obeys the settings of the folder it is
//! in, which may name programs (`core.fsmonitor`, `core.sshCommand`), and
//! the folder may be somebody else's, unpacked here.

use std::fs;
use std::path::{Path, PathBuf};

/// No index is larger (Chromium's has 50 MB).
const LARGEST: u64 = 1 << 30;

/// The repository around `dir`: its top directory and its git directory
/// (a linked worktree's `.git` is a file that names it).
fn repository(dir: &Path) -> Option<(&Path, PathBuf)> {
    let root = dir.ancestors().find(|d| d.join(".git").exists())?;
    let git = root.join(".git");
    if git.is_dir() {
        return Some((root, git));
    }
    let text = read(&git)?;
    let named = std::str::from_utf8(&text).ok()?.strip_prefix("gitdir:")?;
    Some((root, root.join(named.trim())))
}

/// A regular file's bytes.
fn read(file: &Path) -> Option<Vec<u8>> {
    let m = fs::metadata(file).ok()?;
    (m.is_file() && m.len() <= LARGEST)
        .then(|| fs::read(file).ok())
        .flatten()
}

/// The repository's directory holding what its worktrees share.
fn common(git: &Path) -> PathBuf {
    read(&git.join("commondir"))
        .and_then(|t| Some(git.join(std::str::from_utf8(&t).ok()?.trim())))
        .unwrap_or_else(|| git.to_path_buf())
}

/// git tracks `file` (false outside a repository).
#[must_use]
pub fn tracks(file: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let of = || {
        let (root, git) = repository(file.parent()?)?;
        let path = file.strip_prefix(root).ok()?.as_os_str().as_bytes();
        let settings = read(&common(&git).join("config")).unwrap_or_default();
        let sha256 = String::from_utf8_lossy(&settings).lines().any(|l| {
            l.to_lowercase().split_whitespace().collect::<String>() == "objectformat=sha256"
        });
        let hash = if sha256 { 32 } else { 20 };
        let index = read(&git.join("index"))?;
        let (found, rest) = holds(&index, path, hash)?;
        // a split index: most of its entries are in another file, `link`'s
        let shared = || {
            let link = rest.strip_prefix(b"link")?.get(4..4 + hash)?;
            let name: String = link.iter().map(|b| format!("{b:02x}")).collect();
            let index = read(&git.join(format!("sharedindex.{name}")))?;
            Some(holds(&index, path, hash)?.0)
        };
        Some(found || shared().unwrap_or(false))
    };
    of().unwrap_or(false)
}

/// Whether an index (git's `index-format`, versions 2 to 4) has an entry
/// for `path`, and what follows its entries. None: it is no index.
fn holds<'a>(index: &'a [u8], path: &[u8], hash: usize) -> Option<(bool, &'a [u8])> {
    let word = |at: usize| Some(u32::from_be_bytes(*index.get(at..)?.first_chunk()?));
    if !index.starts_with(b"DIRC") {
        return None;
    }
    let version = word(4).filter(|v| (2..=4).contains(v))?;
    let mut at = 12;
    let mut name: Vec<u8> = Vec::new();
    let mut found = false;
    for _ in 0..word(8)? {
        let start = at;
        at += 40 + hash; // the file's times, mode and size, and its hash
        let more = version > 2 && index.get(at)? & 0x40 != 0;
        at += if more { 4 } else { 2 };
        if version == 4 {
            // how much of the name before goes, then what comes for it
            let mut cut = 0usize;
            for i in 0.. {
                let b = *index.get(at)?;
                at += 1;
                cut = cut.checked_mul(128)? + usize::from(b & 0x7f);
                if b & 0x80 == 0 {
                    break;
                }
                cut += 1;
                if i > 8 {
                    return None;
                }
            }
            name.truncate(name.len().checked_sub(cut)?);
        } else {
            name.clear();
        }
        let len = index.get(at..)?.iter().position(|&b| b == 0)?;
        name.extend_from_slice(&index[at..at + len]);
        at += len + 1;
        if version < 4 {
            at = start + (at - start).next_multiple_of(8);
        }
        found = found || name == path;
    }
    Some((found, index.get(at..)?))
}

/// A `.gitignore` above `file`, the repository's own list or the user's
/// names it (a pattern that only matches it isn't seen). True outside a
/// repository, where nothing is to be ignored.
#[must_use]
pub fn ignores(file: &Path) -> bool {
    let settings = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".config")));
    ignored(file, settings.map(|d| d.join("git/ignore")))
}

/// `ignores`, with the user's list.
pub(crate) fn ignored(file: &Path, own: Option<PathBuf>) -> bool {
    let Some((root, git)) = file.parent().and_then(repository) else {
        return true;
    };
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let lists = file
        .ancestors()
        .skip(1)
        .take_while(|d| d.starts_with(root))
        .map(|d| d.join(".gitignore"));
    lists
        .chain([common(&git).join("info/exclude")])
        .chain(own)
        .filter_map(|f| read(&f))
        .any(|text| {
            String::from_utf8_lossy(&text)
                .lines()
                .any(|l| l.trim().trim_start_matches("**").trim_start_matches('/') == name)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn git(dir: &Path, args: &[&str]) {
        let done = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=a", "-c", "user.email=a@b"])
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        assert!(done.unwrap().success(), "git {args:?}");
    }

    #[test]
    fn what_a_repository_tracks() {
        for setup in [
            &[][..],
            &["update-index", "--index-version", "4"],
            &["update-index", "--skip-worktree", "a/.rda.toml"], // version 3
            &["update-index", "--split-index"],
        ] {
            for format in ["sha1", "sha256"] {
                let d = tempfile::tempdir().unwrap();
                let of = |f: &str| tracks(&d.path().join(f));
                assert!(!of("a/.rda.toml"));
                git(d.path(), &["init", "-q", "--object-format", format]);
                assert!(!of("a/.rda.toml"), "no index yet");
                for f in [
                    ".gitignore",
                    "a/.rda",
                    "a/.rda.toml",
                    "a/b/c",
                    "a/b/long name",
                    "z",
                ] {
                    let f = d.path().join(f);
                    fs::create_dir_all(f.parent().unwrap()).unwrap();
                    fs::write(f, "").unwrap();
                }
                git(d.path(), &["add", "."]);
                if !setup.is_empty() {
                    git(d.path(), setup);
                }
                fs::write(d.path().join("a/new"), "").unwrap();
                for f in [
                    ".gitignore",
                    "a/.rda",
                    "a/.rda.toml",
                    "a/b/c",
                    "a/b/long name",
                    "z",
                ] {
                    assert!(of(f), "{f} {format} {setup:?}");
                }
                for f in ["a/new", "a/b", "a/.rda.tom", ".rda.toml", "a/z"] {
                    assert!(!of(f), "{f} {format} {setup:?}");
                }
                // a linked worktree has its own index
                git(d.path(), &["commit", "-q", "-m", "a"]);
                let w = tempfile::tempdir().unwrap();
                let w = w.path().join("w");
                git(d.path(), &["worktree", "add", "-q", w.to_str().unwrap()]);
                assert!(tracks(&w.join("a/.rda.toml")), "{format} {setup:?}");
                git(&w, &["rm", "-q", "--cached", "--sparse", "a/.rda.toml"]);
                assert!(!tracks(&w.join("a/.rda.toml")), "{format} {setup:?}");
                assert!(of("a/.rda.toml"));
            }
        }
    }

    #[test]
    fn an_index_cut_off_or_changed() {
        let d = tempfile::tempdir().unwrap();
        git(d.path(), &["init", "-q"]);
        for f in ["a", "b", "c"] {
            fs::write(d.path().join(f), f).unwrap();
        }
        git(d.path(), &["add", "."]);
        for version in ["2", "4"] {
            git(d.path(), &["update-index", "--index-version", version]);
            let whole = fs::read(d.path().join(".git/index")).unwrap();
            assert!(holds(&whole, b"c", 20).unwrap().0);
            for n in 0..whole.len() {
                let _ = holds(&whole[..n], b"c", 20);
                for b in [0, 0x7f, 0xff] {
                    let mut changed = whole.clone();
                    changed[n] = b;
                    let _ = holds(&changed, b"c", 20);
                }
            }
        }
        // no file, or none that ends
        fs::remove_file(d.path().join(".git/index")).unwrap();
        git(d.path(), &["config", "core.fsmonitor", "false"]);
        let fifo = d.path().join(".git/index");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(!tracks(&d.path().join("a")));
    }
}
