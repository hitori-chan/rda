//! Go programs: what rda adds to IDA's golang plugin.

use super::*;

#[test]
fn go_program() {
    let e = Env::new(&["goclient"]);
    e.obj("open goclient");
    // the pass: the stack check's callee takes nothing, the fields' tags,
    // and IDA's function comments that repeat the name gone
    let rec = &e.obj("info")["recovered"];
    assert_eq!(
        (&rec["go_stack_checks"], &rec["go_tags"]),
        (&json!(2), &json!(3)),
        "{rec}"
    );
    assert!(rec["go_comments_dropped"].as_u64().unwrap() > 1000, "{rec}");
    // each function's parameters, as many as its stack check spills
    assert!(rec["go_prototypes"].as_u64().unwrap() > 1000, "{rec}");
    // what never returns, though its code has a `ret`: the code behind a
    // call of it is another block's. `Gosched` comes back from `mcall`
    let stops = col(&e.rows("fn ls -f 'noret = true' --limit 0"), "name");
    for f in ["throw", "gopanic", "fatalthrow", "goexit1", "panicBounds"] {
        assert!(stops.contains(&format!("runtime.{f}")), "{f}: {stops:?}");
    }
    assert!(!stops.contains(&"runtime.Gosched".into()), "{stops:?}");
    let c = e.ok(&["dec", "internal/abi.(*Type).DescriptorSize"]);
    has(&c, &["runtime.gopanic("]);
    assert!(!c.contains("JUMPOUT"), "{c}");
    let t = e.obj("type get main.Hello");
    has(
        t[0]["code"].as_str().unwrap(),
        &[
            "string ID; ///< json:\"id\"",
            "uint64 Session; ///< json:\"user,omitempty\"",
            "string Path; ///< json:\"work_dir\" xml:\"path\"",
        ],
    );
    assert_eq!(
        col(t[0]["fields"].as_array().unwrap(), "name comment"),
        [
            "ID json:\"id\"",
            "Session json:\"user,omitempty\"",
            "Path json:\"work_dir\" xml:\"path\"",
            "Plain -"
        ]
    );

    // a method's C: its receiver typed, one header line, the stack check
    // and the atomics' loops folded, a duration said as Go says it
    let sleep = "main.(*Client).Sleep";
    let c = e.ok(&["dec", sleep]);
    let head: Vec<&str> = c.lines().take(2).collect();
    has(
        head[0],
        &["(folded: 1 go_stack_check, 2 go_atomic; --raw shows every line)"],
    );
    has(head[1], &["(`*main.Client` a1, "]);
    has(
        &c,
        &[
            "atomic_fetch_add(&p_readerCount->v, 1u) + 1;",
            "a1->sleep",
            "0x3B9ACA00 /* 1s */",
            // the receiver stays itself where it's passed on as its first
            // field, a callee takes what it spills
            "`sync.(*RWMutex).rUnlockSlow`(&a1->mu, ",
            "time.Sleep(sleep + 0x3B9ACA00 /* 1s */ * a2);",
        ],
    );
    // a caller passes as many arguments
    let main = e.ok("dec main.main");
    let call = main
        .lines()
        .find(|l| l.contains("`main.(*Client).Sleep`("))
        .unwrap();
    assert_eq!(call.matches(',').count(), 1, "{main}");
    for gone in ["morestack", "__ldaxr", "__stlxr", "arm64HasATOMICS & 1"] {
        assert!(!c.contains(gone), "{gone} in:\n{c}");
    }
    let all = e.ok(&["dec", sleep, "--raw"]);
    has(&all, &["runtime.morestack_noctxt();", "__ldaxr", "__stlxr"]);
    assert!(!all.contains("folded"), "{all}");
    // a folded line is numbered as its own line, and --grep reads the
    // lines it stands for
    let n = |text: &str, what: &str| -> String {
        let line = text.lines().find(|l| l.contains(what)).unwrap();
        line.split_whitespace().next().unwrap().to_string()
    };
    let numbered = e.ok(&["dec", sleep, "--grep", "__stlxr"]);
    let full = e.ok(&["dec", sleep, "--raw", "--grep", "atomic_fetch_add"]);
    assert_eq!(
        n(&numbered, "atomic_fetch_add(&p_readerCount->v, 1u)"),
        n(&full, "atomic_fetch_add(&p_readerCount->v, 1u)"),
        "{numbered}\n{full}"
    );
    has(
        &e.ok("dec 'main.(*Client).Deadline'"),
        &["0x1176592E000LL /* 20m0s */"],
    );

    // xref to a method: the program's call, Go's tables' references left out
    let x = e.run(&["xref", "to", sleep]);
    assert_eq!(loc_fns(&jsonl(&x.out)), ["main.main"], "{x:?}");
    has(
        &x.err,
        &["4 references Go's own tables make (1 stack check, 2 pclntab, 1 type) left out"],
    );
    let every = e.rows(&["xref", "to", sleep, "--all"]);
    assert_eq!(every.len(), 5, "{every:?}");
    assert_eq!(e.rows(&["find", "calls", sleep]).len(), 1);

    // no code where its strings and constants are
    let of = "sorted({rda.ida.section(rda.ida.seg(f)) for f in rda.ida.functions()})";
    lacks(&e.ok(&["py", of]), &["const", "string"]);

    // reading is no work (`store::reading_is_no_work`): its calls' tuples,
    // functions split and strings named are IDA's
    let none = "nothing differs from the baseline";
    let f = "main.main runtime.memmove runtime.mallocgc runtime.newproc1";
    e.run(&format!("dec {f} --out c/"));
    let made = e.ok("type ls -f 'name ~ QWORDs' --count");
    assert!(made.trim().parse::<u32>().unwrap() > 0, "{made}");
    has(&e.ok("export"), &[none]);
    // a prototype and a name people give an item IDA changed are theirs
    let made = e.rows("type ls -f 'name ~ QWORDs' --limit 1")[0]["name"]
        .as_str()
        .unwrap()
        .to_string();
    e.ok(&["type", "field", &made, "0x0", "seconds", "__int64"]);
    e.ok("type apply main.main 'void f(int code)'");
    let x = e.ok("export");
    has(
        &x,
        &[" 1 type, 1 prototype\n", "seconds", "'void(int code)'"],
    );
}
