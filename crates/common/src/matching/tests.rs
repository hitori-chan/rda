//! The matching of two whole programs, `ring1` and `ring2`, as gd's
//! `fingerprints` gave them.

use std::collections::BTreeSet;

use serde_json::json;

use super::fingerprint::{Import, Program};
use super::pair::Pair;

fn ring(text: &str) -> Program {
    Program::read(&serde_json::from_str(text).unwrap()).unwrap()
}

fn rings() -> [Program; 2] {
    [
        ring(include_str!("../../tests/ring1.json")),
        ring(include_str!("../../tests/ring2.json")),
    ]
}

/// (here, there) of each match, from the programs' bases.
fn matches(p: &Pair) -> BTreeSet<(u64, u64)> {
    p.matches
        .iter()
        .map(|m| (m.a - 0x10_0000, m.b - 0x10_0000))
        .collect()
}

/// By the symbols of the two built without `-s`.
const TRUTH: [(u64, u64); 11] = [
    (0x360, 0x360),
    (0x370, 0x370),
    (0x490, 0x380),
    (0x4c0, 0x3c0),
    (0x540, 0x480),
    (0x560, 0x4a0),
    (0x580, 0x4c0),
    (0x590, 0x4d0),
    (0x5d0, 0x510),
    (0x640, 0x580),
    (0x680, 0x5c0),
];

#[test]
fn two_builds_match_with_their_symbols() {
    let [a, b] = rings();
    let p = Pair::new(&a, &b);
    assert_eq!(matches(&p), BTreeSet::from(TRUTH));
    let n = p.counts();
    assert_eq!((n.changed, n.numbers, n.here, n.there), (4, 1, 1, 1));
    // a flag is there or isn't: `-f changed` asks for no more
    let rows = p.rows();
    let with = |k: &str| rows.iter().filter(|r| r.get(k).is_some()).count();
    assert_eq!((rows.len(), with("changed"), with("numbers")), (13, 4, 1));
    assert_eq!((with("only"), with("renamed"), with("name")), (2, 1, 12));
    let push = p.of(0x10_05d0).unwrap();
    assert_eq!(push.instruction(0x10_05e8), Some(0x10_0524));
    let renamed = p.matches.iter().filter(|m| m.renamed).count();
    assert_eq!(renamed, 1, "ring_size is ring_len");
}

#[test]
fn two_builds_match_without_symbols() {
    let [a, b] = rings().map(|mut p| {
        for f in &mut p.functions {
            f.symbols.clear();
            f.name.clear();
        }
        p
    });
    let got = matches(&Pair::new(&a, &b));
    let wrong: Vec<_> = got.difference(&BTreeSet::from(TRUTH)).copied().collect();
    assert_eq!(wrong, [], "of {got:?}");
    assert!(got.len() >= 9, "{got:?}");
}

/// One that no function jumps to still says where it is, and in which image.
#[test]
fn an_import_of_one_side() {
    let [mut a, mut b] = rings();
    let import = |symbol: &str, at: Option<u64>, image: Option<&str>| Import {
        symbol: symbol.into(),
        name: symbol.into(),
        at,
        image: image.map(str::to_string),
    };
    a.imports = vec![
        import("both", None, None),
        import("left", Some(0x10_4000), Some("kext")),
    ];
    b.imports = vec![import("both", None, None), import("came", None, None)];
    let p = Pair::new(&a, &b);
    assert_eq!(p.counts().imports, [1, 1]);
    let rows: Vec<_> = (p.rows().into_iter())
        .filter(|r| r.get("import").is_some())
        .collect();
    let at = p.here.print(0x10_4000);
    assert_eq!(
        rows,
        [
            json!({"name": "left", "address": at, "image": "kext", "only": "this", "import": true}),
            json!({"other": "came", "only": "other", "import": true}),
        ]
    );
}

#[test]
fn each_keeps_the_order() {
    for n in [0, 1, 40, 1000] {
        let v: Vec<usize> = (0..n).collect();
        assert_eq!(super::each(&v, |x| x + 1), (1..=n).collect::<Vec<_>>());
    }
}
