//! What an IDA process changed that the save on disk lacks: the file its
//! package keeps beside the database (`python/rda/unsaved.py`), read once
//! the process is gone.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value as Json;

use super::files::save_stamp;

/// A change, and the save there was as it was made (null: none yet).
#[derive(Debug, Clone)]
struct Change {
    save: Json,
    what: String,
    /// `rda py`'s code, which may have changed nothing.
    maybe: bool,
}

/// The file, read.
#[derive(Debug, Clone, Default)]
pub struct Unsaved {
    changes: Vec<Change>,
}

/// Where it is: `<idb>.unsaved`.
#[must_use]
pub fn path(idb: &Path) -> PathBuf {
    idb.with_extension("i64.unsaved")
}

/// The file beside `idb`. None: there is none, so nothing is known (a
/// process rda doesn't manage, or an older rda's).
#[must_use]
pub fn read(idb: &Path) -> Option<Unsaved> {
    let text = fs::read_to_string(path(idb)).ok()?;
    // a last line cut short is of a change IDA had yet to make
    let mut lines = text
        .split_inclusive('\n')
        .map_while(|l| serde_json::from_str::<Json>(l).ok());
    lines.next()?; // the process's own
    Some(Unsaved {
        changes: lines
            .map(|v| Change {
                save: v["save"].clone(),
                what: v["edit"].as_str().unwrap_or_default().to_string(),
                maybe: v["maybe"] == true,
            })
            .collect(),
    })
}

/// Delete the file: what it lists is saved, told, or gone on purpose.
pub fn forget(idb: &Path) {
    let _ = fs::remove_file(path(idb));
}

/// Delete the file of the process `pid`, closed without saving on purpose:
/// a newer rda's package in it, whose first call that was, knows of none.
pub fn dropped(idb: &Path, pid: u32) {
    let head = fs::read_to_string(path(idb)).unwrap_or_default();
    let head = serde_json::from_str::<Json>(head.lines().next().unwrap_or_default());
    if head.is_ok_and(|h| h["pid"] == pid) {
        forget(idb);
    }
}

/// As many changes as a message names.
const NAMED: usize = 8;

impl Unsaved {
    /// The changes the save on disk lacks: the first made on it, and all
    /// since. A save made after them is another file.
    fn lost(&self, idb: &Path) -> &[Change] {
        let now = save_stamp(idb).unwrap_or(Json::Null);
        let from = self.changes.iter().position(|c| c.save == now);
        &self.changes[from.unwrap_or(self.changes.len())..]
    }

    /// The save on disk lacks some.
    #[must_use]
    pub fn any(&self, idb: &Path) -> bool {
        !self.lost(idb).is_empty()
    }

    /// Them for a message: `` 2 changes to make again: `sym rename a b`,
    /// `py 'f()'` (if it changed anything) ``. None: there are none.
    #[must_use]
    pub fn told(&self, idb: &Path) -> Option<String> {
        let lost = self.lost(idb);
        let named: Vec<String> = lost
            .iter()
            .take(NAMED)
            .map(|c| {
                let maybe = if c.maybe {
                    " (if it changed anything)"
                } else {
                    ""
                };
                format!("`{}`{maybe}", c.what)
            })
            .collect();
        let more = match lost.len().saturating_sub(NAMED) {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        let s = if lost.len() == 1 { "" } else { "s" };
        (!lost.is_empty()).then(|| {
            format!(
                "{} change{s} to make again: {}{more}",
                lost.len(),
                named.join(", ")
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn write(idb: &Path, changes: &[(Json, &str)]) {
        let mut text = json!({"pid": 3, "started": 9}).to_string() + "\n";
        for (save, what) in changes {
            text += &(json!({"save": save, "edit": what}).to_string() + "\n");
        }
        fs::write(path(idb), text).unwrap();
    }

    #[test]
    fn a_save_holds_the_changes_made_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let idb = dir.path().join("a.i64");
        assert!(read(&idb).is_none());
        // no save yet: all are lost
        write(&idb, &[(Json::Null, "cmt set f (line)")]);
        assert!(read(&idb).unwrap().any(&idb));
        let save = |text: &str| {
            let new = dir.path().join("new");
            fs::write(&new, text).unwrap();
            fs::rename(&new, &idb).unwrap();
            save_stamp(&idb).unwrap()
        };
        let first = save("one");
        let prev = dir.path().join("a.i64.prev");
        fs::hard_link(&idb, &prev).unwrap();
        write(&idb, &[(first.clone(), "sym rename a b")]);
        let told = |idb: &Path| read(idb).unwrap().told(idb);
        assert_eq!(
            told(&idb).unwrap(),
            "1 change to make again: `sym rename a b`"
        );
        // saved since; then one more change
        let second = save("two, longer");
        assert_eq!(told(&idb), None);
        write(
            &idb,
            &[(first, "sym rename a b"), (second, "sym rename c d")],
        );
        assert_eq!(
            told(&idb).unwrap(),
            "1 change to make again: `sym rename c d`"
        );
        // the last save is no good, and the one before is back: both are lost
        fs::rename(&prev, &idb).unwrap();
        assert_eq!(
            told(&idb).unwrap(),
            "2 changes to make again: `sym rename a b`, `sym rename c d`"
        );
    }

    #[test]
    fn a_line_cut_short_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let idb = dir.path().join("a.i64");
        write(&idb, &[(Json::Null, "one")]);
        let text = fs::read_to_string(path(&idb)).unwrap();
        fs::write(path(&idb), text + "{\"save\":null,\"ed").unwrap();
        assert_eq!(
            read(&idb).unwrap().told(&idb).unwrap(),
            "1 change to make again: `one`"
        );
    }
}
