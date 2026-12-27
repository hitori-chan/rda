//! What a killed IDA process had not saved: named by the next command.

use std::path::PathBuf;
use std::process::Command;

use super::{Env, has, lacks};

/// The names of the store's files of `hello`, its input aside.
fn files(e: &Env) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(hello(e).parent().unwrap())
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("hello."))
        .collect();
    names.sort();
    names
}

fn hello(e: &Env) -> PathBuf {
    let dir = e.dir.path().join("data/rda/db");
    let db = std::fs::read_dir(dir).unwrap().flatten();
    db.map(|d| d.path().join("hello.i64"))
        .find(|p| p.is_file())
        .unwrap()
}

/// Kill the one IDA process, as a machine out of memory does.
fn kill(e: &Env) {
    let pid = e.rows("status")[0]["pid"].as_u64().unwrap();
    // SAFETY: kill on the pid of a process this test started.
    unsafe { libc::kill(i32::try_from(pid).unwrap(), libc::SIGKILL) };
    while !e.rows("status").is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn what_a_killed_process_had_not_saved_is_named() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    // nothing: it goes without a word, and without a copy of what it unpacked
    e.ok("dec main");
    kill(&e);
    let r = e.run("sym ls main");
    assert_eq!((r.code, r.err.as_str()), (0, ""), "{r:?}");
    // a write IDA refuses is none, nor one undone, nor one saved
    e.fails("sym rename main k1", 1, &["IDA refused the name 'k1'"]);
    assert_eq!(e.rows("undo --list").len(), 0);
    e.ok("sym rename main saved");
    e.ok("save");
    e.ok("cmt set saved 'taken back'");
    e.ok("undo");
    e.ok(&["py", "len(list(functions()))"]);
    e.ok(&["py", r#"idc.set_cmt(resolve("saved"), "a script", 0)"#]);
    e.ok("sym rename saved lost");
    e.ok("sym rename lost again");
    e.ok("undo");
    kill(&e);
    let r = e.run("sym ls saved");
    assert_eq!(r.code, 0, "{r:?}");
    has(&r.out, &["\"name\":\"saved\""]);
    has(
        &r.err,
        &[
            "hello.i64 died without saving: reopened from the last save; what it had not saved is in ",
            r#": 3 changes to make again: `py 'len(list(functions()))'` (if it changed anything), `py 'idc.set_cmt(resolve("saved"), "a script", 0)'`, `sym rename saved lost`"#,
        ],
    );
    let aside = files(&e).iter().filter(|f| f.contains(".crash-")).count();
    assert_eq!(aside, 1);
    // told once
    lacks(&e.run("sym ls saved").err, &["died", "again"]);
    // one closed without saving is no loss, nor as a newer rda's first call
    for upgraded in [false, true] {
        e.ok("sym rename saved unwanted");
        if upgraded {
            e.ok(super::worker::UPGRADED);
        }
        e.ok("close --no-save");
        assert!(!files(&e).contains(&"hello.i64.unsaved".into()));
        lacks(&e.run("sym ls saved").err, &["died", "again"]);
    }
}

/// Another program's change through the same IDA process (ida-nexus's own
/// client: not rda) is unsaved work too.
#[test]
fn another_programs_change_is_named() {
    let e = Env::new(&["hello"]);
    e.obj("open hello");
    e.ok("dec main");
    let code = "import idc; idc.set_name(idc.get_name_ea_simple('main'), 'theirs')";
    let mut c = Command::new("ida-nexus");
    c.args(["python", "-c", code]).arg(hello(&e));
    c.env("IDA_NEXUS_STATE_DIR", e.dir.path().join("nexus"));
    let r = Env::finish(c, "");
    assert_eq!(r.code, 0, "{r:?}");
    kill(&e);
    has(
        &e.run("sym ls main").err,
        &[": 1 change to make again: `changes made without rda`"],
    );
}
