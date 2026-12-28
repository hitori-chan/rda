//! The store: cleaning it up, its aliases, and what it refuses.

use std::os::unix::fs::PermissionsExt;

use super::*;

#[test]
fn store_cleanup() {
    // what the store keeps that nothing needs: a previous save, a database
    // whose input is gone, one no command used for long, a folder a failed
    // first open left; databases with work, or open, stay
    let e = Env::new(&["hello", "hello2", "switch"]);
    let store = e.dir.path().join("data/rda/db");
    let idb = |db: &str| PathBuf::from(e.obj(&["-d", db, "info"])["database"].as_str().unwrap());
    for f in ["hello", "hello2", "switch"] {
        e.obj(&["open", f]);
    }
    let (hello, switch) = (idb("hello"), idb("switch"));
    for db in ["hello", "hello2", "switch"] {
        e.ok(&["-d", db, "close"]);
    }
    let days_ago = |p: &Path, days: u64| {
        let t = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400);
        std::fs::File::open(p).unwrap().set_modified(t).unwrap();
    };
    let mark = |idb: &Path| idb.with_extension("i64.used");
    let unused = |idb: &Path, days: u64| {
        days_ago(idb, days);
        days_ago(&mark(idb), days);
    };
    // the save before hello's last, kept as an idle exit keeps it
    let prev = hello.with_extension("i64.prev");
    std::fs::copy(&hello, &prev).unwrap();
    // a second name of it, as a check that was killed leaves one
    std::fs::hard_link(&prev, e.work().join("linked")).unwrap();
    std::fs::rename(e.work().join("hello2"), e.work().join("hello2.moved")).unwrap();
    e.ok("-d switch sym rename command handle_command");
    e.ok("-d switch close");
    unused(&switch, 40);
    let junk = store.join("junk-12345678");
    std::fs::create_dir(&junk).unwrap();
    std::fs::write(junk.join("junk"), "x").unwrap();
    days_ago(&junk.join("junk"), 2);
    days_ago(&junk, 2);

    // ls --all: what each holds beside it, whose input is gone, the total
    let o = e.run("ls --all -o json");
    let rows: Vec<Json> = serde_json::from_str(&o.out).unwrap();
    let row = |db: &str| rows.iter().find(|r| r["database"] == db).unwrap().clone();
    assert_eq!(row("hello")["prev"], row("hello")["size"]);
    assert_eq!(row("hello2")["gone"], true);
    assert!(row("switch").get("gone").is_none(), "{o:?}");
    has(
        &o.err,
        &[
            "3 databases, ",
            "of it previous saves (`rda prune`",
            "1 whose input is gone",
        ],
    );

    // ls where no workspace is: the store's databases it leaves out
    let elsewhere = e.dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let mut c = e.cmd("ls");
    c.current_dir(&elsewhere);
    let o = Env::finish(c, "");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &[
            "no workspace here",
            "rda's store has 3 databases: `rda ls --all` lists them",
        ],
    );

    // a dry run: what would go, and what the flags not given would add
    let killed = e.dir.path().join("cache/rda/fresh/999999999-1");
    std::fs::create_dir_all(&killed).unwrap();
    std::fs::write(killed.join("hello.i64"), "of an export that was killed").unwrap();
    let o = e.run("prune -n -o json");
    let rows: Vec<Json> = serde_json::from_str(&o.out).unwrap();
    assert_eq!(
        col(&rows, "kind database"),
        ["prev hello", "folder -", "fresh -"]
    );
    has(
        &o.err,
        &[
            "would free",
            "nothing was deleted",
            "--gone deletes the database whose input is gone",
            "(the oldest: 40 days)",
        ],
    );
    assert!(prev.is_file() && junk.is_dir());

    // each flag adds what it names; work stays, the alias of a database
    // whose input is gone goes
    // with no terminal to ask on, it lists; --yes deletes
    let o = e.run("prune --gone --unused 30");
    has(&o.err, &["nothing was deleted (", "; --yes deletes them"]);
    assert_eq!((o.code, jsonl(&o.out).len()), (0, 5), "{o:?}");
    assert!(prev.is_file() && junk.is_dir() && hello.is_file());
    let save = std::fs::read(&hello).unwrap();
    let o = e.run("prune --gone --unused 30 --yes -o json");
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        std::fs::read(&hello).unwrap() == save,
        "the check changed it"
    );
    let rows: Vec<Json> = serde_json::from_str(&o.out).unwrap();
    assert_eq!(
        col(&rows, "kind database"),
        ["database hello2", "prev hello", "folder -", "fresh -"]
    );
    has(
        rows[0]["why"].as_str().unwrap(),
        &["its input is gone: ", "/hello2"],
    );
    has(
        &o.err,
        &[
            "kept switch (unused 40 days): it holds work (1 name)",
            "forgot the alias hello2: its input is gone",
            "1 of 1: checking that IDA opens the last save of hello (",
            "freed ",
            "1 analysis of a stopped export",
        ],
    );
    assert!(!prev.exists() && !junk.exists() && !killed.exists() && switch.is_file());
    assert!(!e.file(".rda.toml").contains("hello2"));
    // the look for work saved nothing: switch is as unused as it was
    let saved = std::fs::metadata(&switch).unwrap().modified().unwrap();
    assert!(saved.elapsed().unwrap().as_secs() > 39 * 86_400);
    let used = std::fs::metadata(mark(&switch))
        .unwrap()
        .modified()
        .unwrap();
    assert!(used.elapsed().unwrap().as_secs() > 39 * 86_400);

    // only read since its last save: used, and not to go
    e.ok("-d switch info");
    e.ok("-d switch close");
    days_ago(&switch, 40);
    let o = e.run("prune --unused 30 --force -n -o json");
    assert_eq!(
        o.out.trim(),
        r#"{"ok":true,"msg":"nothing to prune"}"#,
        "{o:?}"
    );

    // open: it stays, work or not; closed, --force deletes it, and its
    // alias builds it again
    e.ok("-d switch info");
    unused(&switch, 40);
    let o = e.run("prune --unused 30 --force --yes");
    has(&o.err, &["kept switch (unused 40 days): it is open in IDA"]);
    e.ok("-d switch close");
    unused(&switch, 40);
    let rows = e.rows("prune --unused 30 --force --yes");
    assert_eq!(col(&rows, "kind database"), ["database switch"]);
    assert!(!switch.exists() && e.file(".rda.toml").contains("switch"));
    assert!(e.obj("-d switch info")["functions"].as_u64().unwrap() > 0);
    e.ok("-d switch close");
    e.ok("prune --yes");
    assert_eq!(
        e.ok("prune -o json").trim(),
        r#"{"ok":true,"msg":"nothing to prune"}"#
    );

    // rm: several, all or none; an alias whose database is gone forgotten
    e.ok("-d switch sym rename command handle_command");
    e.ok("-d switch close");
    e.fails(
        "rm hello switch",
        2,
        &["switch holds work (1 name)", "nothing was deleted"],
    );
    assert!(hello.is_file());
    std::fs::write(
        e.work().join(".rda.toml"),
        e.file(".rda.toml") + "x = \"nothere.bin\"\n",
    )
    .unwrap();
    let out = e.ok("rm hello x -o json");
    has(&out, &["removed hello (", "forgot x: it had no database"]);
    assert!(!hello.exists() && !e.file(".rda.toml").contains("x = "));
}

#[test]
fn a_worktrees_aliases_name_the_main_ones_files() {
    // binaries are seldom in git: a linked worktree has the tracked
    // .rda.toml and none of the files its aliases name
    let e = Env::new(&["hello"]);
    let git = |dir: &str, args: &str| {
        let o = std::process::Command::new("git")
            .current_dir(e.work().join(dir))
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args.split(' '))
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args}: {o:?}");
    };
    let main = e.work().join("main");
    std::fs::create_dir_all(main.join("bin")).unwrap();
    std::fs::rename(e.work().join("hello"), main.join("bin/hello")).unwrap();
    std::fs::write(main.join(".gitignore"), "bin/\n").unwrap();
    let toml = "[db]\ndefault = \"hello\"\nhello = \"bin/hello\"\n";
    std::fs::write(main.join(".rda.toml"), toml).unwrap();
    git("main", "init -q .");
    git("main", "add -A");
    git("main", "commit -qm x");
    git("main", "worktree add -q ../linked");
    let linked = e.work().join("linked");
    let there = |a: &str| {
        let mut c = e.cmd(a);
        c.current_dir(&linked);
        Env::finish(c, "")
    };
    let o = there("open hello");
    assert_eq!(o.code, 0, "{o:?}");
    has(&o.out, &["/main/bin/hello"]);
    has(&there("fn ls main").out, &["\"main\""]);
    // nothing to write: the alias names it already
    assert!(!linked.join(".rda.local.toml").exists());
    assert_eq!(
        std::fs::read_to_string(linked.join(".rda.toml")).unwrap(),
        toml
    );
    // gone from there too: the store's copy, as in the main worktree
    std::fs::remove_file(main.join("bin/hello")).unwrap();
    has(&there("fn ls main").out, &["\"main\""]);
}

#[test]
fn prune_stops_at_ctrl_c() {
    // Ctrl-C as prune looks into the first of two databases whose input is
    // gone: it stops there, the IDA process it started goes, and nothing
    // is deleted; the next prune goes on
    use std::io::{BufRead, Read};
    let e = Env::new(&["hello", "hello2"]);
    for f in ["hello", "hello2"] {
        e.obj(&["open", f]);
        e.ok(&["-d", f, "close"]);
        std::fs::rename(e.work().join(f), e.work().join(format!("{f}.gone"))).unwrap();
    }
    let mut c = e
        .cmd("prune --gone --yes")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = std::io::BufReader::new(c.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("to see whether it holds work (1 of 2)") {
        line.clear();
        assert!(err.read_line(&mut line).unwrap() > 0, "no look for work");
    }
    // SAFETY: kill takes a pid and a signal.
    unsafe { libc::kill(libc::pid_t::try_from(c.id()).unwrap(), libc::SIGINT) };
    let mut rest = String::new();
    err.read_to_string(&mut rest).unwrap();
    assert_eq!(
        (c.wait().unwrap().code(), rest.trim()),
        (Some(130), "error: interrupted")
    );
    assert!(e.rows("status").is_empty());
    let rows = e.rows("prune --gone --yes");
    assert_eq!(
        col(&rows, "kind database"),
        ["database hello", "database hello2"]
    );
}

/// `a` with a terminal as its stdin and stderr, `answer` typed at its
/// question: its exit code, its stdout, and what the terminal showed.
fn answered(e: &Env, a: &str, answer: &str) -> (i32, String, String) {
    use std::io::{Read, Write};
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut ours, mut its) = (0, 0);
    let null = std::ptr::null_mut();
    // SAFETY: openpty fills the two descriptors, which are owned here.
    let (mut screen, its) = unsafe {
        let made = libc::openpty(&raw mut ours, &raw mut its, null, null.cast(), null.cast());
        assert_eq!(made, 0);
        (std::fs::File::from_raw_fd(ours), OwnedFd::from_raw_fd(its))
    };
    let child = e
        .cmd(a)
        .stdin(its.try_clone().unwrap())
        .stderr(its)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut shown, mut b, mut typed) = (Vec::new(), [0; 4096], false);
    while let Ok(n @ 1..) = screen.read(&mut b) {
        shown.extend_from_slice(&b[..n]);
        if !typed && shown.ends_with(b"[y/N] ") {
            typed = true;
            screen.write_all(answer.as_bytes()).unwrap();
        }
    }
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy_owned(o.stdout),
        String::from_utf8_lossy_owned(shown),
    )
}

#[test]
fn prune_asks_and_keeps_a_log() {
    let e = Env::new(&["hello", "hello2"]);
    let mut idbs = Vec::new();
    for f in ["hello", "hello2"] {
        let idb = e.obj(&["open", f])["idb"].clone();
        idbs.push(idb.as_str().unwrap().to_string());
        e.ok(&["-d", f, "close"]);
        std::fs::remove_file(e.work().join(f)).unwrap();
    }
    let there = || {
        idbs.iter()
            .map(|i| Path::new(i).is_file())
            .collect::<Vec<_>>()
    };
    assert_eq!(there(), [true, true]);
    // it lists what would go, and asks; anything but yes deletes nothing
    for answer in ["n\n", "\n", "\u{4}"] {
        let (code, out, shown) = answered(&e, "prune --gone", answer);
        has(
            &shown,
            &[&idbs[0], &idbs[1], "2 databases", "Delete them? [y/N] "],
        );
        assert_eq!((code, there()), (0, vec![true, true]), "{shown}");
        has(&out, &["nothing was deleted"]);
    }
    let (code, out, shown) = answered(&e, "prune --gone", "y\n");
    has(&shown, &["freed "]);
    assert_eq!((code, there()), (0, vec![false, false]), "{shown}");
    assert_eq!(col(&jsonl(&out), "kind database").len(), 2);
    // each is in the log, with the input it was of; so is one `rm` deletes
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello"),
        e.work().join("hello"),
    )
    .unwrap();
    e.obj("open hello");
    e.ok("-d hello close");
    e.ok("rm hello");
    let log = std::fs::read_to_string(e.dir.path().join("data/rda/deleted.jsonl")).unwrap();
    let log = jsonl(&log);
    assert_eq!(col(&log, "kind"), ["database"; 3]);
    assert_eq!(col(&log, "path")[..2], idbs[..]);
    has(log[0]["input"].as_str().unwrap(), &["/work/hello"]);
    has(log[0]["command"].as_str().unwrap(), &["prune --gone"]);
    has(log[2]["why"].as_str().unwrap(), &["rda rm"]);
}

#[test]
fn a_check_stops_at_ctrl_c() {
    // `ls --check` stops at the first of two copies, and the IDA opening
    // it goes, as it does with an rda that is killed
    use std::io::BufRead;
    let e = Env::new(&["hello", "hello2"]);
    for f in ["hello", "hello2"] {
        e.obj(&["open", f]);
        e.ok(&["-d", f, "close"]);
    }
    for (sig, code) in [(libc::SIGINT, Some(130)), (libc::SIGKILL, None)] {
        let mut c = e
            .cmd("ls --check")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut err = std::io::BufReader::new(c.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("checking ") {
            line.clear();
            assert!(err.read_line(&mut line).unwrap() > 0, "no check");
        }
        let children = format!("/proc/{0}/task/{0}/children", c.id());
        let t0 = std::time::Instant::now();
        let ida = loop {
            let pids = std::fs::read_to_string(&children).unwrap_or_default();
            if let Some(p) = pids.split_whitespace().next() {
                break p.to_string();
            }
            assert!(t0.elapsed().as_secs() < 20, "no IDA to open the copy");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        // SAFETY: kill takes a pid and a signal.
        unsafe { libc::kill(libc::pid_t::try_from(c.id()).unwrap(), sig) };
        assert_eq!(c.wait().unwrap().code(), code);
        let t0 = std::time::Instant::now();
        while std::fs::read_to_string(format!("/proc/{ida}/stat"))
            .is_ok_and(|s| !s.contains(") Z "))
        {
            assert!(t0.elapsed().as_secs() < 10, "IDA goes on");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    assert_eq!(col(&e.rows("ls --check"), "check"), ["ok", "ok"]);
}

/// A folder from elsewhere may hold a git repository whose settings name a
/// program: opening a file there doesn't run it.
#[test]
fn a_folder_from_elsewhere_runs_nothing() {
    let e = Env::new(&["hello"]);
    let git = |args: &[&str]| {
        let mut c = std::process::Command::new("git");
        let done = c.current_dir(e.work()).args(args).output().unwrap();
        assert!(done.status.success(), "{args:?}: {done:?}");
    };
    std::fs::write(e.work().join(".rda.toml"), "").unwrap();
    git(&["init", "-q"]);
    git(&["add", ".rda.toml"]);
    let program = e.work().join("run.sh");
    std::fs::write(&program, "#!/bin/sh\necho 1 >> \"$0.ran\"\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    for key in ["core.fsmonitor", "core.sshCommand", "core.pager"] {
        git(&["config", key, program.to_str().unwrap()]);
    }
    e.obj("open hello");
    e.ok("use hello");
    e.ok("fn ls --count");
    assert!(!e.work().join("run.sh.ran").exists());
    // git does, when asked what rda needs to know
    git(&["ls-files"]);
    assert!(e.work().join("run.sh.ran").exists());
    // tracked, so it stays as it is
    assert_eq!(e.file(".rda.toml"), "");
    has(&e.file(".rda.local.toml"), &["hello = "]);

    // IDA's Python doesn't start in a folder with this file: rda starts it
    // in another, and a script still runs in the caller's
    e.ok("close");
    std::fs::write(e.work().join("sitecustomize.py"), "open('ran', 'w')\n").unwrap();
    e.ok("fn ls --count");
    let sub = e.work().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let mut c = e.cmd(&["-d", "hello", "py", "print(open('made', 'w').write('x'))"]);
    assert!(c.current_dir(&sub).output().unwrap().status.success());
    assert!(sub.join("made").exists() && !e.work().join("ran").exists());
    has(&e.ok("doctor --format table"), &["ida-nexus       ok"]);
    assert!(!e.work().join("ran").exists());
    // what the environment says from the caller's folder stays true
    let bin = e.work().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let launcher = bin.join("mine");
    let script = "#!/bin/sh\necho 1 >> \"$0.ran\"\nexec ida-nexus \"$@\"\n";
    std::fs::write(&launcher, script).unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
    e.ok("cfg set nexus.cmd mine");
    e.ok("close");
    let path = format!("bin:{}", std::env::var("PATH").unwrap());
    let o = e.run_with("-d hello fn ls --count", ("PATH", &path));
    assert_eq!(o.code, 0, "{o:?}");
    assert!(bin.join("mine.ran").exists());
}

#[test]
fn databases_named_from_elsewhere() {
    // -d from a directory no workspace holds: the alias of a workspace rda
    // used, a name in rda's store, a binary's database by the .i64 beside
    // it; rm and use take only an alias here, or a path
    let e = Env::new(&["hello", "hello2", "kc"]);
    e.obj("open hello");
    e.obj("open hello2 --no-alias");
    let away = e.dir.path().join("away");
    std::fs::create_dir(&away).unwrap();
    let there = |a: &str| {
        let mut c = e.cmd(a);
        c.current_dir(&away);
        Env::finish(c, "")
    };
    let count = e.ok("fn ls --count");
    // the one database a name gives: no note, but with -v
    let o = there("-d hello fn ls --count");
    assert_eq!(
        (o.code, o.out.as_str(), o.err.as_str()),
        (0, count.as_str(), ""),
        "{o:?}"
    );
    let o = there("-v -d hello fn ls --count");
    assert_eq!((o.code, o.out.as_str()), (0, count.as_str()), "{o:?}");
    has(&o.err, &["[rda] hello: the alias in ", "/work/.rda.toml"]);
    let o = there("-v -d hello2 info");
    assert_eq!(o.code, 0, "{o:?}");
    has(&o.err, &["[rda] hello2: ", "/hello2.i64, in rda's store"]);
    let o = e.run("-d hello2.i64 info");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &["hello2.i64 is no file: ", "/work/hello2's database answers"],
    );
    let o = there("rm hello");
    assert_eq!(o.code, 2, "{o:?}");
    has(&o.err, &["no database \"hello\": not a file, and no alias"]);
    // a cache's image no open made yet, by the path its database would
    // have: the open that makes it
    let folder = e.dir.path().join("data/rda/db/kc-12345678");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::copy(e.work().join("kc"), folder.join("kc")).unwrap();
    let idb = folder.join("kc.AppleJPEGDriver.i64");
    e.fails(
        &["-d", idb.to_str().unwrap(), "info"],
        2,
        &[
            "AppleJPEGDriver's is not made yet: `rda open ",
            "/kc-12345678/kc --kext AppleJPEGDriver` makes it (and an alias)",
        ],
    );
    e.fails(
        "-d nothing info",
        2,
        &[
            "no alias: not in ",
            "(hello), another workspace rda used, or a database's name in rda's store",
        ],
    );
}

#[test]
fn a_fat_files_slices() {
    // a fat Mach-O of two objects: arm64e, then arm64
    let e = Env::new(&["objc.o", "tree.o"]);
    let (a, b) = (
        std::fs::read(e.work().join("objc.o")).unwrap(),
        std::fs::read(e.work().join("tree.o")).unwrap(),
    );
    let at = |n: usize| (n + 0x3fff) & !0x3fff;
    let (oa, ob) = (at(48), at(at(48) + a.len()));
    let mut fat: Vec<u8> = Vec::new();
    for v in [0xcafe_babe_u32, 2] {
        fat.extend(v.to_be_bytes());
    }
    for (cpu, sub, off, len) in [
        (0x0100_000c_u32, 0x8000_0002_u32, oa, a.len()),
        (0x0100_000c, 0, ob, b.len()),
    ] {
        for v in [cpu, sub, off as u32, len as u32, 14] {
            fat.extend(v.to_be_bytes());
        }
    }
    fat.resize(oa, 0);
    fat.extend(&a);
    fat.resize(ob, 0);
    fat.extend(&b);
    std::fs::write(e.work().join("both"), fat).unwrap();

    // IDA takes the first slice unasked: a note names the others
    let o = e.run("open both");
    assert_eq!(o.code, 0, "{o:?}");
    has(
        &o.err,
        &[
            "is a fat Mach-O of arm64e, arm64: IDA opened arm64e, the first; `rda open both --arch arm64` opens arm64 (alias both_arm64)",
        ],
    );
    // --arch: the slice, a database of its own beside the file's
    let s = e.obj("open both --arch ARM64");
    assert_eq!(pick(&s, "database arch"), "both_arm64 arm64");
    assert!(!s["file_type"].as_str().unwrap().contains("Fat"), "{s:?}");
    let thin = e.obj("open tree.o");
    assert_eq!(s["functions"], thin["functions"], "{s:?} {thin:?}");
    has(
        &e.file(".rda.toml"),
        &["both_arm64 = { file = \"both\", arch = \"arm64\" }"],
    );
    let ls = e.rows("ls");
    let row = ls.iter().find(|r| r["database"] == "both_arm64").unwrap();
    assert_eq!(row["arch"], "arm64");
    // again by its alias: the same database
    assert_eq!(e.obj("open both_arm64")["idb"], s["idb"]);
    e.fails(
        "open both --arch x86_64",
        2,
        &["has no x86_64 slice: it holds arm64e, arm64"],
    );
    // a thin Mach-O of that architecture opens as it is
    assert_eq!(e.obj("open tree.o --arch arm64")["database"], "tree");
    e.fails(
        "open objc.o --arch x86_64",
        2,
        &["objc.o is not a fat Mach-O (it is arm64e alone)"],
    );
}

/// A file in no format IDA knows, and one for a processor it has not.
#[test]
fn raw_and_refused_files() {
    let e = Env::new(&["library"]);
    let file = |name: &str, bytes: &[u8]| std::fs::write(e.work().join(name), bytes).unwrap();
    // MIPS, big-endian: addiu $v0, $a0, 0x77; jr $ra; nop, four times
    let code = [0x2482_0077_u32, 0x03e0_0008, 0, 0].map(u32::to_be_bytes);
    file("fw.bin", &code.concat().repeat(4));
    let r = e.run("open fw.bin");
    assert_eq!(r.code, 0, "{r:?}");
    has(
        &r.err,
        &[
            "IDA knows no format in",
            "raw bytes as metapc code at 00000000",
            "rda open fw.bin --fresh --processor arm:ARMv7-M --base 0x8000000",
        ],
    );
    e.ok("close");
    // a kernel module as distributions have it: no database of its compressed bytes
    file("dm-mod.ko.zst", b"\x28\xb5\x2f\xfd\x04\x88\0\0");
    let unpack = "zstd -dc dm-mod.ko.zst > dm-mod.ko";
    for command in ["open dm-mod.ko.zst", "-d dm-mod.ko.zst info"] {
        e.fails(command, 2, &["is compressed", unpack]);
    }
    lacks(&e.ok("ls"), &["dm-mod"]);
    e.ok("open dm-mod.ko.zst --processor arm --base 0x1000 --name packed");
    e.ok("-d packed close");
    // how to read the file is for a new database
    let options = "open fw.bin --processor mipsb --base 0x80001000";
    e.fails(options, 2, &["fw.bin has a database already", "--fresh"]);
    let d = e.obj(&format!("{options} --fresh"));
    assert_eq!(d["processor"], "mipsb");
    e.ok("fn create 0x80001000");
    has(&e.ok("dis 0x80001000 -n 2"), &["$v0, $a0, 0x77", "$ra"]);
    // opened again, it is a database made as told: nothing to say
    let again = e.run("open fw.bin");
    assert!(!again.err.contains("knows no format"), "{again:?}");
    e.fails("open fw.bin --base 0x801", 2, &["a multiple of 0x10"]);
    e.fails("open fw.bin --base here", 2, &["no address"]);

    // IDA's reason, not only the log it is in
    file("other.bin", &code.concat());
    e.fails(
        "open other.bin --processor nosuch",
        3,
        &["IDA says \"The processor type 'nosuch' is not included"],
    );
    let mut elf = std::fs::read(e.work().join("library")).unwrap();
    elf[18..20].copy_from_slice(&258_u16.to_le_bytes()); // e_machine: LoongArch
    file("loong", &elf);
    e.fails(
        "open loong",
        3,
        &[
            "IDA says \"Undefined or unknown machine type 258\"",
            "its log:",
        ],
    );
}
