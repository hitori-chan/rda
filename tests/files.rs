//! The store, the workspace file and the background jobs' records, as two
//! commands at once, a killed one or a hostile file leave them: no IDA.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use rda::cmds::open;
use rda::workspace::{self, Default, Entry, Workspace};
use rda::{background, dsc, kc, nexus, store};

/// This test binary's own store, cache and settings.
fn home() -> &'static Path {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let all = Path::new(env!("CARGO_TARGET_TMPDIR"));
        for old in fs::read_dir(all).unwrap().flatten() {
            // an earlier run's: nothing deletes a static at the end of its own
            if let Some(pid) = old.file_name().to_string_lossy().strip_prefix("files-")
                && !Path::new("/proc").join(pid).exists()
            {
                let _ = fs::remove_dir_all(old.path());
            }
        }
        let d = all.join(format!("files-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for (var, sub) in [
            ("XDG_DATA_HOME", "data"),
            ("XDG_CACHE_HOME", "cache"),
            ("XDG_CONFIG_HOME", "config"),
            ("IDA_NEXUS_STATE_DIR", "nexus"),
        ] {
            fs::create_dir_all(d.join(sub)).unwrap();
            // SAFETY: every test calls this before anything that reads them,
            // and the others wait in `get_or_init` meanwhile.
            unsafe { std::env::set_var(var, d.join(sub)) };
        }
        d
    })
}

/// A new folder of a test's own.
fn dir(name: &str) -> PathBuf {
    let d = home().join(name);
    fs::create_dir_all(&d).unwrap();
    d
}

/// rda in `d`, with this binary's store and settings.
fn rda(d: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rda"));
    c.args(args).current_dir(d).stdin(Stdio::null());
    c
}

/// The database path of a new input, its store folder made.
fn stored(d: &Path, name: &str, text: &str) -> PathBuf {
    let f = d.join(name);
    fs::write(&f, text).unwrap();
    let db = store::locate(&f).unwrap();
    fs::create_dir_all(db.idb.parent().unwrap()).unwrap();
    db.idb
}

#[test]
fn removing_a_database_leaves_its_siblings_files() {
    let idb = stored(&dir("siblings"), "fat", "a fat file");
    let d = idb.parent().unwrap();
    let one = d.join("fat.arm64.i64");
    fs::write(&one, "done").unwrap();
    // the other slice, in its first analysis: no .i64 yet
    let id0 = d.join("fat.x86_64.id0");
    fs::write(&id0, "live").unwrap();
    store::remove_idb(&one).unwrap();
    assert!(!one.exists());
    assert!(id0.exists());
    // a third's, set aside by a --fresh whose build failed
    fs::remove_file(&id0).unwrap();
    fs::write(&one, "done").unwrap();
    let work = d.join("fat.i386.i64.replaced-1").join("fat.i386.i64");
    fs::create_dir(work.parent().unwrap()).unwrap();
    fs::write(&work, "work").unwrap();
    store::remove_idb(&one).unwrap();
    assert!(work.exists());
    // and no prune takes that folder for an empty one
    assert!(!store::empty_folders(Duration::ZERO).contains(&d.to_path_buf()));
    fs::remove_dir_all(work.parent().unwrap()).unwrap();
    assert!(store::empty_folders(Duration::ZERO).contains(&d.to_path_buf()));
}

#[test]
fn a_replaced_database_goes_back_when_none_was_built() {
    let idb = stored(&dir("back"), "prog", "a program");
    fs::write(&idb, "the work").unwrap();
    let aside = store::move_aside(&idb, "replaced").unwrap();
    assert!(!idb.exists());
    fs::write(idb.with_extension("id1"), "the failed build's").unwrap();
    assert!(store::put_back(&idb, &aside));
    assert_eq!(fs::read_to_string(&idb).unwrap(), "the work");
    assert!(!aside.exists());
    assert!(!idb.with_extension("id1").exists());
    // a database there now stays
    let aside = store::move_aside(&idb, "replaced").unwrap();
    fs::write(&idb, "the new one").unwrap();
    assert!(!store::put_back(&idb, &aside));
    assert_eq!(fs::read_to_string(&idb).unwrap(), "the new one");
    assert!(aside.join(idb.file_name().unwrap()).exists());
}

#[test]
fn a_failed_open_deletes_only_what_it_unpacked() {
    let idb = stored(&dir("unpacked"), "prog", "another program");
    let (old, new) = (idb.with_extension("id0"), idb.with_extension("id1"));
    fs::write(&old, "closed unpacked").unwrap();
    let since = SystemTime::now();
    fs::File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(since - Duration::from_secs(60))
        .unwrap();
    fs::write(&new, "this open's").unwrap();
    store::drop_unpacked(&idb, since);
    assert!(old.exists());
    assert!(!new.exists());
}

#[test]
fn an_index_entry_survives_another_commands_hash() {
    let d = dir("index");
    let big = d.join("big");
    fs::write(&big, vec![1u8; 60_000_000]).unwrap();
    let export = d.join("work.rda");
    fs::write(&export, "x").unwrap();
    let idb = PathBuf::from("/x/y.i64");
    std::thread::scope(|s| {
        s.spawn(|| store::locate(&big).unwrap());
        std::thread::sleep(Duration::from_millis(50));
        store::remember_export(&idb, &export);
    });
    assert_eq!(store::last_export(&idb), Some(export));
}

#[test]
fn a_build_with_the_same_size_and_time_is_another_file() {
    let f = dir("hash").join("fw.bin");
    let put = |text: &str| {
        fs::write(&f, text).unwrap();
        fs::File::options()
            .write(true)
            .open(&f)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_168_335_660))
            .unwrap();
        store::locate(&f).unwrap().idb
    };
    let a = put("build A");
    std::thread::sleep(Duration::from_millis(20)); // the kernel's clock tick
    assert_ne!(a, put("build B"));
}

#[test]
fn a_jobs_record_never_stops_another_process() {
    let jobs = home().join("cache/rda/jobs");
    fs::create_dir_all(&jobs).unwrap();
    let mut other = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    // the job's process is gone, and its pid is another's now
    let record = jobs.join(format!("{}.json", other.id()));
    fs::write(
        &record,
        serde_json::json!({
            "pid": other.id(), "started": 1, "idb": "/x/y.i64", "database": "y",
            "cmd": "find_c", "asked": {}, "progress": "",
        })
        .to_string(),
    )
    .unwrap();
    background::stop(Path::new("/x/y.i64"), None);
    assert!(other.try_wait().unwrap().is_none());
    assert!(!record.exists());
    other.kill().unwrap();
    other.wait().unwrap();
}

#[test]
fn a_second_file_of_the_same_name_gets_its_own_alias() {
    home();
    let d = tempfile::tempdir().unwrap();
    for b in ["v1", "v2", "v3"] {
        fs::create_dir(d.path().join(b)).unwrap();
        fs::write(d.path().join(b).join("kext.macho"), b).unwrap();
    }
    let entry = |b: &str| Entry::file(d.path().join(b).join("kext.macho"));
    let file = d.path().join(workspace::FILE);
    let open = |b: &str| {
        let ws = Workspace::load(Some(d.path().to_path_buf())).unwrap();
        let alias = ws.free_alias(&entry(b));
        workspace::add(&file, &alias, &entry(b), Default::IfNone).unwrap();
        alias
    };
    assert_eq!([open("v1"), open("v2")], ["kext", "kext_2"]);
    // the name of a file that is gone is free again
    fs::remove_file(d.path().join("v1/kext.macho")).unwrap();
    assert_eq!(open("v3"), "kext");
    let ws = Workspace::load(Some(d.path().to_path_buf())).unwrap();
    assert_eq!(ws.default.as_deref(), Some("kext"));
    assert_eq!(ws.alias("kext_2"), Some(&entry("v2")));
}

#[test]
fn files_of_one_name_opened_at_once_get_an_alias_each() {
    home();
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join(workspace::FILE);
    let entries: Vec<Entry> = (0..8)
        .map(|n| {
            let dir = d.path().join(format!("v{n}"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("kext.macho"), "x").unwrap();
            Entry::file(dir.join("kext.macho"))
        })
        .collect();
    std::thread::scope(|s| {
        for e in &entries {
            s.spawn(|| workspace::add_new(&file, e, Default::IfNone).unwrap());
        }
    });
    let ws = Workspace::load(Some(d.path().to_path_buf())).unwrap();
    assert_eq!(ws.dbs.len(), 8);
    for e in &entries {
        let a = ws.alias_of(e).expect("an alias").to_string();
        // opened again: the one it has
        assert_eq!(
            workspace::add_new(&file, e, Default::IfNone).unwrap(),
            (a, false)
        );
    }
}

#[test]
fn the_default_is_the_first_openeds() {
    home();
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join(workspace::FILE);
    // two opens that both began before there was a workspace
    for n in ["a", "b"] {
        workspace::add(&file, n, &Entry::file(d.path().join(n)), Default::IfNone).unwrap();
    }
    let ws = Workspace::load(Some(d.path().to_path_buf())).unwrap();
    assert_eq!(ws.default.as_deref(), Some("a"));
    // `default` is [db]'s own key
    let e = Entry::file(d.path().join("default"));
    assert_eq!(workspace::alias_for(&e), "db");
    assert!(workspace::add(&file, "default", &e, Default::Keep).is_err());
}

#[test]
fn writers_of_one_workspace_file_take_turns() {
    home();
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join(workspace::FILE);
    fs::write(&file, "# mine\n[cfg]\nlimit = 5\n").unwrap();
    std::thread::scope(|s| {
        for n in 0..8 {
            let (file, d) = (&file, d.path());
            s.spawn(move || {
                for i in 0..10 {
                    let a = format!("a{n}_{i}");
                    workspace::add(file, &a, &Entry::file(d.join(&a)), Default::Keep).unwrap();
                }
            });
        }
    });
    let text = fs::read_to_string(&file).unwrap();
    assert!(text.starts_with("# mine\n[cfg]\nlimit = 5\n"), "{text}");
    assert_eq!(text.matches(" = \"a").count(), 80, "{text}");
}

#[test]
fn a_link_to_a_settings_file_stays_a_link() {
    let d = dir("link");
    let (real, link) = (d.join("real.toml"), d.join("link.toml"));
    fs::write(&real, "[db]\n").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    workspace::add(&link, "a", &Entry::file(d.join("a")), Default::Keep).unwrap();
    assert!(link.is_symlink());
    assert!(fs::read_to_string(&real).unwrap().contains("a = "));
}

#[test]
fn a_dyld_cache_opened_by_its_copy_keeps_its_links() {
    let d = dir("dyld");
    let top = d.join("dyld_shared_cache_arm64e");
    let mut h = vec![0u8; 0x400];
    h[..16].copy_from_slice(b"dyld_v1  arm64e\0");
    fs::write(&top, &h).unwrap();
    let sub = d.join("dyld_shared_cache_arm64e.01");
    fs::write(&sub, "sub").unwrap();
    let db = store::locate(&top).unwrap();
    store::prepare(&db).unwrap();
    let link = db.source.with_file_name("dyld_shared_cache_arm64e.01");
    assert_eq!(fs::read_link(&link).unwrap(), sub);
    store::prepare(&store::locate(&db.source).unwrap()).unwrap();
    assert_eq!(fs::read_link(&link).unwrap(), sub);
}

#[test]
fn a_hostile_header_is_an_error() {
    let d = dir("hostile");
    // a kext's name past its load command
    let mut b = vec![0u8; 64];
    for (at, v) in [
        (0, 0xfeed_facf_u32),
        (4, 0x0100_000c),
        (8, 2),
        (12, 0xc),
        (16, 1),
        (32, 0x8000_0035),
        (36, 32),
        (56, 0x1000),
    ] {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    let f = d.join("kc");
    fs::write(&f, &b).unwrap();
    assert!(kc::read(&f).is_err());
    // four billion images
    let mut h = vec![0u8; 0x400];
    h[..16].copy_from_slice(b"dyld_v1  arm64e\0");
    h[0x10..0x14].copy_from_slice(&0x238u32.to_le_bytes());
    h[0x1c4..0x1c8].copy_from_slice(&u32::MAX.to_le_bytes());
    let f = d.join("dyld_shared_cache_arm64e");
    fs::write(&f, &h).unwrap();
    assert!(dsc::read(&f).is_err());
    // a plist as deep as the stack
    assert!(kc::plist::parse(&format!("<plist>{}", "<array>".repeat(200_000))).is_err());
}

#[test]
fn stderr_without_a_reader_and_names_that_drive_a_terminal() {
    let d = dir("stderr");
    // `rda … 2>&1 | head -1`: the command ends as it would have
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut gone = rda(&d, &["-d", "nope", "dec", "x"]);
    assert_eq!(gone.stderr(writer).status().unwrap().code(), Some(2));
    // an escape sequence in a name is said, not sent
    let o = rda(&d, &["open", "\u{1b}[2J\u{9b}2J"]).output().unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(err.contains(r"\x1b[2J\x9b2J"), "{err:?}");
    assert!(!err.chars().any(|c| c.is_control() && c != '\n'), "{err:?}");
}

#[test]
fn an_alias_named_as_a_folder_opens() {
    let d = dir("alias");
    fs::create_dir(d.join("kext")).unwrap();
    fs::write(d.join(".rda.toml"), "[db]\nkext = \"gone.macho\"\n").unwrap();
    let o = rda(&d, &["open", "kext"]).output().unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(err.contains("gone.macho: No such file"), "{err}");
}

#[test]
fn rm_forgets_no_alias_whose_file_it_cannot_read() {
    let d = dir("unread");
    fs::create_dir(d.join("kext.macho")).unwrap(); // there, and no file
    let aliases = d.join(".rda.local.toml");
    fs::write(
        &aliases,
        "[db]\nkext = \"kext.macho\"\nold = \"gone.macho\"\n",
    )
    .unwrap();
    let o = rda(&d, &["rm", "kext"]).output().unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(!o.status.success() && err.contains("isn't known"), "{err}");
    assert!(fs::read_to_string(&aliases).unwrap().contains("kext ="));
    let o = rda(&d, &["rm", "kext", "old", "--force"]).output().unwrap();
    let out = String::from_utf8(o.stdout).unwrap() + &String::from_utf8(o.stderr).unwrap();
    assert!(
        out.contains("forgot kext; a database it may have stays")
            && out.contains("forgot old: it had no database"),
        "{out}"
    );
    assert!(!aliases.exists()); // nothing left in it
}

/// IDA makes a new database's files before it locks them: only the claim of
/// the rda that started it says that they are in use.
#[test]
fn a_database_another_rda_is_opening_is_left_alone() {
    let d = dir("claimed");
    let shared = stored(&d, "prog", "a program opened elsewhere");
    // in a store of its own: a prune looks at all there is
    let data = d.join("data");
    let idb = data.join(shared.strip_prefix(home().join("data")).unwrap());
    fs::create_dir_all(idb.parent().unwrap()).unwrap();
    fs::copy(d.join("prog"), idb.with_file_name("prog")).unwrap();
    fs::write(&idb, "a save").unwrap();
    let id0 = idb.with_extension("id0");
    fs::write(&id0, "just made").unwrap();
    let run = |args: &[&str]| {
        let mut c = rda(&d, args);
        let o = c.env("XDG_DATA_HOME", &data).output().unwrap();
        let err = String::from_utf8(o.stderr).unwrap();
        (o.status.success(), err)
    };
    let claim = nexus::try_claim(&idb).unwrap().unwrap();
    assert!(nexus::try_claim(&idb).unwrap().is_none());
    let (done, err) = run(&["rm", "prog", "--force"]);
    assert!(!done && err.contains("another rda is opening"), "{err}");
    fs::remove_file(d.join("prog")).unwrap();
    let (done, err) = run(&["prune", "--gone", "--force", "--yes"]);
    assert!(done && err.contains("another rda is opening"), "{err}");
    assert!(idb.exists() && id0.exists());
    drop(claim);
    let (done, err) = run(&["prune", "--gone", "--force", "--yes"]);
    assert!(done, "{err}");
    assert!(!idb.exists() && !id0.exists());
}

/// A database that another command saved since rda looked into it for work
/// is not deleted.
#[test]
fn a_database_saved_meanwhile_is_no_longer_free() {
    let d = dir("saved");
    // one each: what another test starts has this process's locks for a moment
    let (as_seen, since) = (stored(&d, "one", "one"), stored(&d, "two", "two"));
    fs::write(&as_seen, "a save").unwrap();
    fs::write(&since, "a save").unwrap();
    drop(open::still_free(&as_seen, open::saved_at(&as_seen)).unwrap());
    let seen = open::saved_at(&since);
    let later = SystemTime::now() + Duration::from_secs(5);
    let f = fs::File::options().write(true).open(&since).unwrap();
    f.set_modified(later).unwrap();
    let e = open::still_free(&since, seen).err().unwrap().to_string();
    assert!(e.contains("another command has saved"), "{e}");
}

/// ida-nexus resolves the links of a path whose file isn't there yet.
#[test]
fn a_new_databases_key_stays_once_it_is_made() {
    let d = dir("linked");
    fs::create_dir(d.join("disk")).unwrap();
    std::os::unix::fs::symlink("disk", d.join("data")).unwrap();
    let idb = d.join("data/prog-1/prog.i64");
    let new = nexus::idb_key(&idb);
    fs::create_dir(d.join("disk/prog-1")).unwrap();
    assert_eq!(new, nexus::idb_key(&idb));
    fs::write(&idb, "a save").unwrap();
    assert_eq!(new, nexus::idb_key(&idb));
    assert_eq!(new, nexus::idb_key(&d.join("disk/prog-1/prog.i64")));
}
