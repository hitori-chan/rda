use serde_json::json;

use super::*;
use crate::error::Error;

/// List options as written: `PATTERN -f 'size > 10' --limit 5`.
fn opts(line: &str) -> QueryArgs {
    let mut a = QueryArgs::default();
    let mut w = crate::cmds::tools::split(line).unwrap().into_iter();
    while let Some(k) = w.next() {
        if k == "--count" {
            a.count = true;
            continue;
        }
        if !k.starts_with('-') {
            a.pattern = Some(k);
            continue;
        }
        let v = w.next().unwrap();
        match k.as_str() {
            "-f" => a.filter = Some(v),
            "--fields" => a.fields = Some(v),
            "--sort" => a.sort = Some(v),
            "--limit" => a.limit = Some(v.parse().unwrap()),
            "--offset" => a.offset = Some(v.parse().unwrap()),
            _ => panic!("{k}"),
        }
    }
    a
}

/// A plan in one line, with a default cap of 1000: what the package is
/// asked for | what is left to do here (`-`: nothing; `cap`: the
/// default cap, a cut list says so).
fn shape(line: &str, field: Option<&str>) -> String {
    let p = Plan::build(&opts(line), Some(1000), field).unwrap();
    let fetch = fetch_to_value(&p.fetch, serde_json::Map::new());
    let mut s: Vec<String> = (fetch.as_object().unwrap().iter())
        .map(|(k, v)| match v {
            Json::Bool(true) => k.clone(),
            Json::String(s) => format!("{k}={s}"),
            v => format!("{k}={v}"),
        })
        .collect();
    s.push("|".into());
    match p.post {
        None => s.push("-".into()),
        Some(q) => {
            if q.filter.is_some() {
                s.push("filter".into());
            }
            if q.sort.is_some() {
                s.push("sort".into());
            }
            if let Some(o) = q.offset {
                s.push(format!("offset={o}"));
            }
            if let Some(l) = q.limit {
                s.push(format!("{}={l}", if q.hint { "cap" } else { "limit" }));
            }
            if q.count_only {
                s.push("count".into());
            }
        }
    }
    s.join(" ")
}

#[test]
fn an_empty_alternative_is_an_error() {
    for p in ["'a|'", "'|a'", "'a||b'", "'(a|)'"] {
        let e = Plan::build(&opts(p), Some(1000), Some("name")).unwrap_err();
        assert!(e.to_string().contains("an empty alternative"), "{p}: {e}");
    }
    for p in [r"'a\|'", r"'\|'", r"'a\||b'"] {
        Plan::build(&opts(p), Some(1000), Some("value")).unwrap(); // the character
    }
}

#[test]
fn what_is_fetched_and_what_is_left() {
    let check = |field: Option<&str>, cases: &[(&str, &str)]| -> Vec<String> {
        cases
            .iter()
            .map(|(line, want)| (line, shape(line, field), want))
            .filter(|(_, got, want)| got != *want)
            .map(|(line, got, _)| format!("{line}: {got}"))
            .collect()
    };
    // no field the package filters on
    let mut wrong = check(
        None,
        &[
            // the default cap, nothing to do here; 0 = all
            ("", "limit=1000 | -"),
            ("--limit 0", "limit=0 | limit=0"),
            ("--limit 25", "limit=25 | limit=25"),
            // a sort sees every row, and never lifts the cap
            ("--sort size --limit 5", "limit=0 | sort limit=5"),
            ("--sort -size --limit 0", "limit=0 | sort limit=0"),
            // a count: the package's total when nothing here changes
            // which rows there are
            ("--count", "limit=0 count_only | count"),
            ("--count --limit 5", "limit=0 count_only | limit=5 count"),
            ("--offset 3", "limit=1003 | offset=3 cap=1000"),
        ],
    );
    wrong.extend(check(
        Some("name"),
        &[
            // a filter the package's substring match answers exactly:
            // capped there
            ("-f name~PK", "limit=1000 filter=PK | filter cap=1000"),
            (
                "-f name~PK --limit 20",
                "limit=20 filter=PK | filter limit=20",
            ),
            // a superset of the rows: every row of it, the filter here
            (
                "-f name^PK_ --limit 10",
                "limit=0 filter=PK_ | filter limit=10",
            ),
            (
                "-f 'name$PK_' --limit 10",
                "limit=0 filter=PK_ | filter limit=10",
            ),
            (
                "-f 'name~PK AND size>10'",
                "limit=0 filter=PK | filter cap=1000",
            ),
            // ls PATTERN: the package's field contains it, ANDed with -f
            ("init", "limit=1000 filter=init | filter cap=1000"),
            // a name's `*`: any text; its longest part goes to IDA
            ("'*hrottl*'", "limit=1000 filter=hrottl | filter cap=1000"),
            ("'AGX*Queue'", "limit=0 filter=Queue | filter cap=1000"),
            ("'*'", "limit=1000 | -"),
            (
                "init -f 'size > 10'",
                "limit=0 filter=init | filter cap=1000",
            ),
            // nothing to push: every row, unfiltered
            ("-f size>100", "limit=0 | filter cap=1000"),
            ("-f name!=PK", "limit=0 | filter cap=1000"),
            // a regular expression goes to IDA too
            (
                "-f 'name=~\"^x\"'",
                "limit=1000 filter_regex=^x | filter cap=1000",
            ),
            (
                "'main|init'",
                "limit=1000 filter_regex=main|init | filter cap=1000",
            ),
            (
                "'^x' -f 'size > 10'",
                "limit=0 filter_regex=^x | filter cap=1000",
            ),
            ("-f 'NOT name~x'", "limit=0 | filter cap=1000"),
            ("-f comment~x", "limit=0 | filter cap=1000"),
            ("--sort -size", "limit=0 | sort cap=1000"),
            ("--count", "limit=0 count_only | count"),
            (
                "--count -f name~main",
                "limit=0 count_only filter=main | filter count",
            ),
            ("--count -f size>10", "limit=0 | filter count"),
            // a page starts in the package when nothing here comes first
            ("--offset 5", "limit=1000 offset=5 | -"),
            ("--offset 0", "limit=1000 | -"),
            ("--offset 3 --sort size", "limit=0 | sort offset=3 cap=1000"),
        ],
    ));
    // scopes: the image or the functions a search reads (supersets); not
    // when rows outside them may match
    wrong.extend(check(
        Some("loc"),
        &[
            (
                "-f 'image = libLLVM'",
                "limit=0 image=libLLVM | filter cap=1000",
            ),
            (
                "-f 'image ~ PMGR'",
                "limit=0 image_like=PMGR | filter cap=1000",
            ),
            (
                "-f \"image = libLLVM AND image ~ LLVM\"",
                "limit=0 image=libLLVM | filter cap=1000",
            ),
            (
                "-f 'function ~ Enc'",
                "limit=0 function=Enc | filter cap=1000",
            ),
            (
                "-f \"function ^ 'AGX::' AND image = libLLVM\"",
                "limit=0 image=libLLVM function=AGX:: | filter cap=1000",
            ),
            (
                "-f 'function ~ Enc OR kind = data'",
                "limit=0 | filter cap=1000",
            ),
            ("-f 'NOT function ~ Enc'", "limit=0 | filter cap=1000"),
            ("-f \"function =~ 'Enc.*der'\"", "limit=0 | filter cap=1000"),
        ],
    ));
    // a string's text holds `*` as itself
    wrong.extend(check(
        Some("value"),
        &[("'*'", "limit=1000 filter=* | filter cap=1000")],
    ));
    assert!(wrong.is_empty(), "{wrong:#?}");
    // an invalid regex fails before anything is fetched
    assert!(Plan::build(&opts(r#"-f 'name=~"foo(bar"'"#), Some(1000), None).is_err());
}

#[test]
fn rows_here_filter_sort_offset_limit_fields() {
    let rows: Vec<Json> = (0..10)
        .map(|i| json!({"id": i, "name": format!("f{i:02}")}))
        .collect();
    let run = |line: &str| {
        let post = Plan::build(&opts(line), None, None).unwrap().post.unwrap();
        post.process(rows.clone(), Format::Jsonl, true).unwrap()
    };
    // in that order (SQL's paging)
    let out = run("-f 'id>=5' --sort -id --offset 1 --limit 3 --fields name");
    assert_eq!(
        out,
        "{\"name\":\"f08\"}\n{\"name\":\"f07\"}\n{\"name\":\"f06\"}\n"
    );
    assert_eq!(run("--count --limit 3 --offset 1"), "3\n");
    // ls PATTERN and -f: both
    let p = Plan::build(&opts("init -f 'size > 10'"), Some(1000), Some("name")).unwrap();
    let f = p.post.unwrap().filter.unwrap();
    for (row, keep) in [
        (json!({"name": "_init", "size": 27}), true),
        (json!({"name": "_init", "size": 5}), false),
        (json!({"name": "main", "size": 50}), false),
    ] {
        assert_eq!(f.keeps(&row).unwrap(), keep, "{row}");
    }
    // `*` in a name: any text, in any case, anywhere in it
    let p = Plan::build(&opts("'agx*queue'"), Some(1000), Some("name")).unwrap();
    let f = p.post.unwrap().filter.unwrap();
    for (name, keep) in [
        ("AGXCommandQueue::submit", true),
        ("IOAGXQueue", true),
        ("AGXQueue", true),
        ("QueueAGX", false),
    ] {
        assert_eq!(f.keeps(&json!({"name": name})).unwrap(), keep, "{name}");
    }
    // a count from the package's total: the page applied to it
    let post = Plan::build(
        &opts("--count --offset 10 --limit 5"),
        Some(1000),
        Some("name"),
    )
    .unwrap()
    .post
    .unwrap();
    let counts = [1137, 12, 3].map(|t| post.count_from_total(t));
    assert_eq!(counts, ["5\n", "2\n", "0\n"]);
}

#[test]
fn local_rows_cap_only_when_asked() {
    let rows: Vec<Json> = (0..150).map(|i| json!({"n": i})).collect();
    let lines = |cap| {
        let p = Plan::local(&QueryArgs::default(), cap).unwrap();
        let hint = p.hint;
        let out = p.process(rows.clone(), Format::Jsonl, true).unwrap();
        (out.lines().count(), hint)
    };
    assert_eq!(lines(Some(100)), (100, true));
    assert_eq!(lines(None), (150, false));
}

#[test]
fn fields_naming_nothing_is_an_error() {
    let rows = [
        json!({"name": "a", "size": 1}),
        json!({"name": "b", "tags": []}),
    ];
    let check = |f: &[&str]| {
        let f: Vec<String> = f.iter().map(ToString::to_string).collect();
        check_fields(&rows, &f).map_err(|e| e.to_string())
    };
    assert!(check(&["name", "nosuch"]).is_ok() && check(&["tags"]).is_ok());
    assert!(check_fields(&[], &["nosuch".into()]).is_ok());
    let e = check(&["nosuch"]).unwrap_err();
    assert!(e.contains("fields here: name, size, tags"), "{e}");
    let e = check(&["count"]).unwrap_err();
    assert!(e.ends_with("; --count prints the row count"), "{e}");
}

#[test]
fn sort_is_total_over_mixed_and_missing_fields() {
    let rows = [
        json!({"v": "zeta"}),
        json!({"v": 3}),
        json!({}),
        json!({"v": "0x10"}),
        json!({"v": true}),
        json!({"v": "0x9"}),
        json!({"v": null}),
        json!({"v": 1.5}),
    ];
    let order = |keys: &str| {
        let r = Order::parse(keys).sort(rows.to_vec());
        Json::from(r.iter().map(|x| x["v"].clone()).collect::<Vec<_>>()).to_string()
    };
    assert_eq!(order("v"), r#"[1.5,3,"0x9","0x10","zeta",true,null,null]"#);
    // descending reverses within a kind; missing stays last
    assert_eq!(order("-v"), r#"[3,1.5,"0x10","0x9","zeta",true,null,null]"#);
    // ties keep the order they came in; a second key breaks them
    let ties: Vec<Json> = [(1, "b"), (0, "x"), (1, "a"), (0, "x")]
        .iter()
        .enumerate()
        .map(|(i, (k, s))| json!({"k": k, "s": s, "i": i}))
        .collect();
    let ids = |keys: &str| -> Vec<u64> {
        (Order::parse(keys).sort(ties.clone()))
            .iter()
            .map(|r| r["i"].as_u64().unwrap())
            .collect()
    };
    assert_eq!(ids("k"), [1, 3, 0, 2]);
    assert_eq!(ids("-k,s"), [2, 0, 1, 3]);
}

#[test]
fn a_sort_between_kinds_and_within_them() {
    let order = |keys: &str, values: Json| {
        let rows = values.as_array().unwrap().iter().map(|v| json!({"v": v}));
        let sorted = Order::parse(keys).sort(rows.collect());
        Json::from(sorted.iter().map(|r| r["v"].clone()).collect::<Vec<_>>()).to_string()
    };
    let mixed =
        json!([null, [2], "b", "00401000", 7, false, "0x9", "B", -1, {"a": 1}, "deadbeef", 7.5]);
    assert_eq!(
        order("v", mixed.clone()),
        r#"[-1,7,7.5,"0x9","00401000","B","b","deadbeef",[2],false,{"a":1},null]"#
    );
    assert_eq!(
        order("-v", mixed),
        r#"[7.5,7,-1,"00401000","0x9","deadbeef","b","B",{"a":1},false,[2],null]"#
    );
    // as doubles these are equal
    let big = json!([
        9_007_199_254_740_993_u64,
        9_007_199_254_740_992_u64,
        u64::MAX,
        i64::MIN
    ]);
    assert_eq!(
        order(" v ,", big),
        "[-9223372036854775808,9007199254740992,9007199254740993,18446744073709551615]"
    );
}

#[test]
fn a_page_of_a_count() {
    for (line, total, want) in [
        ("--count", 7, "7\n"),
        ("--count --limit 0", 7, "7\n"),
        ("--count --limit 0 --offset 2", 7, "5\n"),
        ("--count --limit 5 --offset 2", 7, "5\n"),
        ("--count --limit 5 --offset 9", 7, "0\n"),
    ] {
        let post = || {
            Plan::build(&opts(line), Some(3), None)
                .unwrap()
                .post
                .unwrap()
        };
        assert_eq!(post().count_from_total(total), want, "{line}");
        let rows = (0..total).map(|i| json!({"i": i})).collect();
        assert_eq!(
            post().process(rows, Format::Table, true).unwrap(),
            want,
            "{line}"
        );
    }
}

#[test]
fn columns_kept_and_dropped() {
    let row = || json!({"a": 1, "b": 2, "c": 3});
    for (fields, want) in [
        ("c, a,,nosuch", r#"{"c":3,"a":1}"#),
        ("-a, c", r#"{"b":2}"#),
        ("-a,-c", r#"{"b":2}"#),
        ("-nosuch", r#"{"a":1,"b":2,"c":3}"#),
    ] {
        assert_eq!(
            project_object(row(), fields).unwrap().to_string(),
            want,
            "{fields}"
        );
    }
    assert_eq!(project_object(json!([1]), "a").unwrap(), json!([1]));
    for fields in ["nosuch", "", " , ", "-"] {
        assert!(
            matches!(project_object(row(), fields), Err(Error::Usage(_))),
            "{fields:?}"
        );
    }
}

#[test]
fn rows_left_of_a_part() {
    let rows = || vec![json!({"n": 1}), json!("text"), json!({"n": "x"})];
    let kept = |line: &str, part| {
        let post = Plan::build(&opts(line), None, None).unwrap().post.unwrap();
        post.kept(rows(), true, part)
            .map(|r| Json::from(r).to_string())
    };
    // the rows elsewhere may have the field
    assert_eq!(kept("--fields m", true).unwrap(), r#"[{},"text",{}]"#);
    assert!(kept("--fields m", false).is_err());
    assert_eq!(kept("--offset 1 --limit 1", false).unwrap(), r#"["text"]"#);
    assert_eq!(kept("--offset 9 --limit 1", false).unwrap(), "[]");
    // an error in any row is the answer, whatever the limit
    assert!(kept("-f 'n = 1' --limit 1", false).is_ok());
    assert!(kept("-f 'n != x' --limit 1", false).is_err());
}
