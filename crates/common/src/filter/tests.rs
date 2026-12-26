use super::*;
use serde_json::json;

pub(super) fn eval(expr: &str, data: &Json) -> Result<bool> {
    Filter::parse(expr)?.keeps(data)
}

/// Each of `yes` keeps `row`, each of `no` drops it.
#[track_caller]
pub(super) fn keeps(row: &Json, yes: &[&str], no: &[&str]) {
    for (fs, want) in [(yes, true), (no, false)] {
        for f in fs {
            assert_eq!(eval(f, row).unwrap(), want, "{f} on {row}");
        }
    }
}

#[test]
fn text_compares_with_numbers() {
    let holds = |f: &str, v: Json| {
        Filter::parse(f)
            .unwrap()
            .keeps(&serde_json::json!({"v": v}))
            .unwrap()
    };
    for (f, v, yes) in [
        ("v != 0x0", "a2 + 1", true),
        ("v != 0", "&g", true),
        ("v = 0", "&g", false),
        ("v != 0", "0", false),
        ("v != 0", "0x10", true),
        ("v = 16", "0x10", true),
        ("v = -1", "-1", true),
        ("v < 32", "0x10", true),
        ("v < 32", "a2", false),
        ("v IN [0, 5]", "0", true),
        ("v IN [0, 5]", "0x5", true),
        ("v IN [0, 5]", "a2", false),
        ("v != 0", "fffffe0007c4e0b0", true),
    ] {
        assert_eq!(holds(f, v.into()), yes, "{f} of {v:?}");
    }
    // 401000 is no address: 0x401000 is
    assert!(
        Filter::parse("v = 401000")
            .unwrap()
            .keeps(&serde_json::json!({"v": "00401000"}))
            .is_err()
    );
}

#[test]
fn only_a_regex_python_reads_alike_is_pushed() {
    for (p, plain) in [
        ("^sub_[0-9a-f]+", true),
        (r"init|exit\.", true),
        (r"\-\[Foo .*\]", true),
        ("(?:a|b)+?", true),
        ("[^_$]+", true),
        (r"\p{Lu}init", false),
        ("(?<n>x)", false),
        ("(?i)x", false),
        ("^sub_[[:xdigit:]]+$", false),
        ("[a-z&&[^b]]", false),
        ("[]a]", false),
        (r"\b{start}x", false),
        (r"\<x", false),
        (r"\x{41}", false),
    ] {
        let f = Filter::parse(&format!("name =~ '{p}'")).unwrap();
        let want = plain.then(|| (p.to_string(), true));
        assert_eq!(f.regex_for("name"), want, "{p}");
    }
    // a `$` that Python has before a last newline too, and classes that
    // hold other characters there: text with one of those passes
    for (p, python, whole) in [
        ("^a$|b$", r"^a\Z|b\Z", true),
        (r"a\$[$]", r"a\$[$]", true),
        (r"\w+$", r"\w+\Z|[^\x00-\x1b\x20-\x7f]", false),
        (r"[^\s]|\bx", r"[^\s]|\bx|[^\x00-\x1b\x20-\x7f]", false),
        (r"\\w\d", r"\\w\d", true),
    ] {
        let f = Filter::matching("name", p).unwrap();
        assert_eq!(f.regex_for("name"), Some((python.into(), whole)), "{p}");
    }
}

#[test]
fn numbers_and_text() {
    // = is exact, case and all
    keeps(
        &json!({"size": 100, "name": "main"}),
        &[
            "size>50",
            "size >= 100",
            "size != 99",
            "size < 101",
            "name = main",
        ],
        &["size != 100", "size < 100", "name = MAIN"],
    );
    // ~ ^ $ any case; =~ a regular expression
    keeps(
        &json!({"name": "PK_APPITEM_ask"}),
        &["name~pk", "name^PK_", "name$ask", r#"name=~"^PK_""#],
        &[r#"name=~"^sub_""#],
    );
    // numbers hex or decimal; a word led by digits taken whole, as
    // written by a string operator; quotes around spaces
    keeps(
        &json!({"addr": "00100000", "ver": "1.2.3", "n": 42, "v": "1.50", "c": "hello world"}),
        &[
            "addr = 00100000",
            "ver = 1.2.3",
            "n = 0x2a",
            "n = 42.0",
            "n > -1 AND n < 0x2b",
            "v ^ 1.50",
            "c = \"hello world\"",
            "c~'hello world'",
        ],
        &[],
    );
    assert!(eval("dec > 100", &json!({"dec": "123"})).unwrap());
}

#[test]
fn addresses_compare_as_numbers() {
    let row = json!({"address": "fffffe0007c4e0b0", "s": "00100010", "t": "00105d10"});
    keeps(
        &row,
        &[
            "address >= 0xfffffe0007c4e000",
            "address < 'fffffe0007c4e0c0'",
            "address = 0xfffffe0007c4e0b0",
            "address IN [0x1, 0xfffffe0007c4e0b0]",
            "s > 0x100000 AND s <= 0x100010",
            "t = 00105d10",
            "t >= 0x105d00 AND t < 00105e00",
            // one digit is the same in hex
            "address > 0",
            "address != 0 AND s >= 9",
        ],
        &["address > 0xfffffe0007c4e0b0", "address = 0", "t < 9"],
    );
    assert!(eval("address > 10", &row).is_err());
}

#[test]
fn names_images_locs_and_paths() {
    let row = json!({"image": "com.apple.AGXG15C", "name": "AGXFirmware::bootFirmware", "loc": "main+0x8",
                     "function": {"name": "t", "refs": {"n": 10}}, "items": [{"k": 1}, {"k": 2}]});
    keeps(
        &row,
        &[
            "image = com.apple.AGXG15C",
            "name = AGXFirmware::bootFirmware",
            "name ^ AGXFirmware::",
            "loc = main+0x8",
            "image IN [com.apple.kernel, com.apple.AGXG15C]",
            "function.name~t",
            "function.refs.n>5",
            "items[1].k = 2",
            "items[0].k > 0",
        ],
        &["image = com.apple.kernel"],
    );
}

#[test]
fn and_or_not_and_presence() {
    // AND binds tighter than OR
    keeps(
        &json!({"name": "crypto_init", "size": 500}),
        &[
            "name~crypto AND size>100",
            "(name~crypto OR name~sub_) AND size>100",
            "NOT name~sub_ AND size>100",
            "!name~sub_ && size>100",
        ],
        &[
            "name~crypto AND size>1000",
            "size>1000 OR size>100 AND name~x",
            "(size>1000 OR size>100) AND name~x",
        ],
    );
    keeps(
        &json!({"name": "foo", "tags": ["decoded"]}),
        &["name !~ bar", "!tags~x AND name!~'zz'"],
        &["tags!~decoded"],
    );
    // a field alone: it is there
    keeps(
        &json!({"name": "f", "changed": true}),
        &[
            "changed",
            "!only AND changed",
            "(only OR changed) AND name = f",
        ],
        &["only"],
    );
    // absent counts as empty and null
    keeps(
        &json!({"a": "x", "b": "", "c": null, "d": []}),
        &["a EXISTS", "b EMPTY", "z EMPTY", "c NULL", "z NULL"],
        &["z EXISTS", "a NULL"],
    );
}

#[test]
fn lists_match_any_element() {
    // = exact; != no element equals; no order on a list
    keeps(
        &json!({"tags": ["Crypto", "reviewed"]}),
        &[
            "tags~crypto",
            "tags = Crypto",
            "tags != network",
            "tags != crypto",
            "tags IN [network, Crypto]",
        ],
        &[
            "tags~network",
            "tags = crypto",
            "tags != Crypto",
            "tags > 1",
            "tags IN [network, CRYPTO]",
        ],
    );
    keeps(&json!({"tags": []}), &["tags != x"], &["tags~x"]);
}

#[test]
fn text_comparisons() {
    let f = Filter::parse("name ~ 'a|b' AND (size > 3 OR loc ~ x) AND NOT image ~ y").unwrap();
    assert_eq!(f.texts(), [("name", "a|b"), ("loc", "x")]);
}

#[test]
fn text_ignores_case_as_lowercase_has_it() {
    keeps(
        &json!({"name": "IOService::Start", "size": 4096, "tags": [7, true]}),
        &[
            "name ~ ioservice",
            "name ~ 'SERVICE::s'",
            "name ^ ios",
            "name $ START",
            "name =~ ^IOS",
            "size ~ 409",
            "tags ~ 7",
            "tags ~ TRUE",
        ],
        &["name ~ services", "name ^ service", "name $ io", "size ^ 5"],
    );
    // text past ASCII as to_lowercase has it: the Kelvin sign is a k,
    // İ an i and a dot
    keeps(
        &json!({"name": "\u{212A}ernel_\u{130}nit", "label": "\u{dc}n\u{ef}code"}),
        &[
            "name ~ kernel",
            "name ^ KERNEL_I",
            "label ~ '\u{fc}N\u{cf}'",
            "label ^ '\u{dc}n'",
            "label =~ '^\u{fc}n'",
        ],
        &["name ~ kernelx", "label $ x", "name =~ ^k$"],
    );
}

#[test]
fn values_a_field_may_have() {
    let v = |f: &str| {
        Filter::parse(f)
            .unwrap()
            .choices("kind")
            .map(|k| k.join(" "))
    };
    assert_eq!(v("kind = displacement").as_deref(), Some("displacement"));
    assert_eq!(v("kind = Data AND size > 4").as_deref(), Some("data"));
    assert_eq!(
        v("kind IN [operand, data]").as_deref(),
        Some("operand data")
    );
    assert_eq!(
        v("kind = data OR kind = operand").as_deref(),
        Some("data operand")
    );
    for f in ["kind = data OR size > 4", "NOT kind = data", "kind ~ disp"] {
        assert_eq!(v(f), None, "{f}");
    }
}

#[test]
fn whole_numbers_are_exact() {
    keeps(
        &json!({"n": 9_007_199_254_740_993_u64, "max": u64::MAX, "min": i64::MIN, "x": 1.5}),
        &[
            "n = 9007199254740993",
            "n > 9007199254740992 AND n < 9007199254740994",
            "n > 9007199254740992.0",
            "max = 18446744073709551615 AND max = 0xffffffffffffffff",
            "max = -0x1 AND max > 18446744073709551614",
            "min = -9223372036854775808 AND min < -9223372036854775807",
            "min < 0x0",
            "x > 1 AND x < 2 AND x = 1.50 AND x != 1",
            "max IN [1, 18446744073709551615]",
        ],
        &[
            "n = 9007199254740992",
            "n = 9007199254740992.0",
            "max = 18446744073709551614",
            "min = 0x8000000000000000",
        ],
    );
}

#[test]
fn values_of_each_kind() {
    let row = json!({"n": 5, "t": "5", "at": "0040100a", "b": true, "o": {"k": 1}, "z": null,
                     "l": ["0x10", 7, false, null, ["q"]], "neg": "-0x10", "hex": "cafe"});
    keeps(
        &row,
        &[
            "b = true AND b != FALSE AND b IN [true]",
            "l = 16 AND l = 0x10 AND l = 7 AND l = false AND l != 8 AND l != abc",
            "l IN [abc, 7]",
            "at = 0x40100A AND at > 9 AND at IN [0040100a] AND at != 0x5",
            "neg = -16 AND neg < 0",
            "hex > 0xcafd AND hex >= 'CAFE' AND hex != 51966",
            "b ~ RU AND n ~ 5 AND n ^ '' AND o.k = 1",
        ],
        &[
            // a decimal fraction and a boolean are no text
            "t = 5.0 OR t != 5.5 OR t = true OR t != true",
            "b = 1 OR b != 1 OR b = 'true' OR n IN [abc, true]",
            "l > 1 OR l ~ q OR l = q OR l = true",
            // null and objects pass nothing
            "z = 1 OR z != 1 OR z ~ '' OR z IN [null] OR o = 1 OR o != 1 OR o ~ k",
            "hex = 0x1 OR t > 0x5 OR neg = 0x10",
        ],
    );
    for (f, want) in [
        ("n = abc", "cannot compare number with \"abc\""),
        ("n != '5'", "cannot compare number with \"5\""),
        ("n = TRUE", "cannot compare number with \"TRUE\""),
        (
            "n < 18446744073709551616",
            "number with \"18446744073709551616\"",
        ),
        ("b < true", "cannot use ordering comparison on booleans"),
        (
            "t < abcg",
            "cannot use ordering comparison on strings (only on numbers and hex addresses)",
        ),
        (
            "at != 10",
            "\"0040100a\" is an address: compare with a 0x… literal (0x10)",
        ),
        ("at IN [5, 401000]", "(0x401000)"),
        ("at < -10", "(-0x10)"),
    ] {
        let e = eval(f, &row).unwrap_err();
        assert!(
            matches!(e, Error::Invalid(_)) && e.to_string().contains(want),
            "{f}: {e}"
        );
    }
    // a part that isn't reached is no error
    keeps(&row, &["n = 5 OR n = abc"], &["n = 6 AND n = abc"]);
}

#[test]
fn not_and_absent_fields() {
    keeps(
        &json!({"name": "f", "items": [1], "c": null}),
        &[
            "NOT size > 1 AND NOT size = 1 AND NOT size != 1 AND NOT size IN [1]",
            "size !~ x AND NOT size ~ '' AND NOT size =~ x",
            "NOT size AND NOT size EXISTS AND NOT name EMPTY AND NOT name NULL",
            "NOT items[1] AND NOT name.x AND NOT name[0] AND NOT items.k",
            "c EXISTS AND c !~ x AND NOT NOT name = f",
        ],
        &[
            "size != 1 OR size ~ '' OR size IN [] OR size =~ ''",
            "NOT size NULL OR NOT size EMPTY OR NOT c NULL",
            "!(name = f)",
        ],
    );
}

#[test]
fn text_is_found_at_any_offset() {
    for (text, needle) in [("Init", "iNIT"), ("x", "X"), ("_@Z[", "_@z["), ("`{", "`{")] {
        let f = Filter::containing("v", needle);
        for at in 0..40 {
            for after in [0, 1, 15, 40] {
                let v = "-".repeat(at) + text + &"-".repeat(after);
                assert!(f.keeps(&json!({"v": v})).unwrap(), "{needle} in {v}");
            }
        }
    }
    // `@` and a backquote, `[` and `{` differ by the bit that letters' case is
    let row = json!({"v": "a@b[c ini inix nit i---t", "u": "\u{dc}ber gr\u{f6}\u{df}e"});
    keeps(
        &row,
        &[
            "u ~ GR\u{d6}\u{df} AND u ^ \u{fc}B AND u $ E",
            "u = '\u{dc}ber gr\u{f6}\u{df}e'",
        ],
        &[
            "v ~ '`b' OR v ~ '{c' OR v ~ init",
            // = and IN fold ASCII letters at most
            "u IN ['\u{fc}ber gr\u{f6}\u{df}e']",
            "v ~ 'a@b[c ini inix nit i---t and more'",
        ],
    );
}

#[test]
fn what_can_be_applied_already() {
    let f = |f: &str| Filter::parse(f).unwrap();
    let some = |s: &str, all| Some((s.to_string(), all));
    for (e, text) in [
        ("name ~ Foo", some("Foo", true)),
        ("name ^ Foo", some("Foo", false)),
        ("name = Foo", some("Foo", false)),
        ("size > 1 AND (name $ Foo AND name ~ x)", some("Foo", false)),
        ("name = 0x10", None),
        ("name !~ Foo", None),
        ("name ~ a OR name ~ b", None),
        ("name.x ~ Foo", None),
    ] {
        assert_eq!(f(e).text_for("name"), text, "{e}");
    }
    assert_eq!(
        f("a = 1 AND name =~ x+").regex_for("name"),
        some("x+", false)
    );
    // Python has a possessive `a++`, no `^*`, and `{ 2 }` is text there
    for re in [
        "a++", "a{2}*", "a+??", "(^)*|^*", r"\b?", "a{ 2 }", r"\ ", "[a--b]",
    ] {
        assert_eq!(
            Filter::matching("name", re).unwrap().regex_for("name"),
            None,
            "{re}"
        );
    }
    assert_eq!(
        f("a = 1 AND name = Foo").required("name").as_deref(),
        Some("Foo")
    );
    assert_eq!(f("name ~ Foo OR name = Foo").required("name"), None);
    assert_eq!(f("kind IN [data, 1]").choices("kind"), None);
    let e = f("a.b[0] = 1 AND NOT (c ~ x OR a !~ y) OR d");
    assert_eq!(e.fields(), ["a", "c", "a", "d"]);
    assert!(e.texts().is_empty());
    let e = Filter::containing("a", "x").and(f("b ~ y"));
    assert_eq!(e.texts(), [("a", "x"), ("b", "y")]);
}

#[test]
fn text_that_is_an_address() {
    for (s, want) in [
        ("0x0", Some(0)),
        ("0XfF", Some(255)),
        ("00401000", Some(0x40_1000)),
        ("fffffe0007c4e0b0", Some(0xffff_fe00_07c4_e0b0)),
        ("0040100", None),
        ("deadbeef", None),
        ("0x", None),
        ("+0401000", None),
        ("00401000h", None),
        ("00000000000401000", None),
    ] {
        assert_eq!(address_value(s), want, "{s}");
    }
}
